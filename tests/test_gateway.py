import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("gateway", Path(__file__).parents[1] / "libexec/gateway.py")
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)
MAC = "02:00:00:00:00:02"


class PolicyTests(unittest.TestCase):
    def test_selected_clients_and_tailnet_are_scoped(self):
        policy = gateway.normalize({
            "interface": "wlan0", "mode": "selected", "clients": [MAC, MAC],
            "tailnet": ["192.168.1.0/25", "192.168.1.128/25"],
        })
        self.assertEqual(policy["clients"], [MAC])
        self.assertEqual(policy["tailnet"], ["192.168.1.0/24"])
        rendered = gateway.rules(policy)
        self.assertIn('iifname "wlan0" ether saddr @clients', rendered)
        self.assertIn('ip daddr @tailnet oifname "tailscale0" return', rendered)
        self.assertIn("ether saddr @clients counter drop", rendered)

    def test_unsafe_or_invalid_input_is_rejected(self):
        for changes in [
            {"mode": "selected", "clients": []}, {"interface": 'wlan0"; flush ruleset'},
            {"tailnet": ["0.0.0.0/0"]}, {"tailnet": ["192.168.1.1/24"]},
            {"clients": ["00:00:00:00:00:00; drop"]}, {"mode": []},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                gateway.normalize({"mode": "all", "interface": "wlan0"} | changes)

    def test_off_does_not_redirect_or_block_forwarding(self):
        rendered = gateway.rules(gateway.normalize({"mode": "off"}))
        self.assertNotIn("redirect to", rendered)
        self.assertNotIn("counter drop", rendered)
        self.assertIn("udp dport 19053 drop", rendered)

    def test_failed_rule_application_keeps_previous_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            policy = state / "policy.json"
            previous = gateway.normalize({"mode": "off"})
            desired = gateway.normalize({"mode": "all", "interface": "wlan0"})
            policy.write_text(json.dumps(previous))
            with patch.multiple(gateway, STATE=state, POLICY=policy):
                with patch.object(gateway, "apply_rules", side_effect=ValueError("test failure")):
                    with self.assertRaises(ValueError):
                        gateway.save(desired)
                self.assertEqual(gateway.saved_policy(), previous)
                self.assertEqual(list(state.iterdir()), [policy])
                with patch.object(gateway, "apply_rules") as apply:
                    gateway.save(desired)
                    apply.assert_called_once_with(desired)
                self.assertEqual(gateway.saved_policy(), desired)
