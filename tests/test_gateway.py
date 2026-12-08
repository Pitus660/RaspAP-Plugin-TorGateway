import importlib.util
from io import BytesIO
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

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

    def test_select_all_and_off_preserve_the_device_list(self):
        existing = gateway.normalize({"mode": "selected", "interface": "wlan0", "clients": [MAC]})
        for mode in ("all", "off"):
            request = json.dumps({"action": "save", "mode": mode}).encode()
            with self.subTest(mode=mode), patch.multiple(
                gateway, saved_policy=lambda: existing, hotspot=lambda: ("wlan0", None),
            ), patch.object(gateway.sys, "stdin", SimpleNamespace(buffer=BytesIO(request))), \
                patch.object(gateway, "save") as save, patch.object(gateway, "run") as run:
                run.return_value.returncode = 0
                gateway.web()
                save.assert_called_once_with(existing | {"mode": mode})


class ControlTests(unittest.TestCase):
    def test_reads_circuits_and_preserves_relay_order(self):
        guard, middle, exit_relay = ("A" * 40, "B" * 40, "C" * 40)
        reply = (
            "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n"
            "250+circuit-status=\r\n"
            f"512 BUILT ${guard}~Guard,${middle}=Middle,${exit_relay} PURPOSE=GENERAL\r\n"
            f"22 BUILT ${guard}~Guard BUILD_FLAGS=IS_INTERNAL PURPOSE=GENERAL\r\n"
            "99 LAUNCHED PURPOSE=GENERAL\r\n"
            ".\r\n250 OK\r\n"
        )
        code, items = gateway.control_reply(BytesIO(reply.encode()))
        self.assertEqual(code, 250)
        self.assertEqual(gateway.bootstrap_progress(items), 100)
        public, building, internal = gateway.parse_circuits(items)
        self.assertTrue(public["public_path"])
        self.assertEqual([relay["fingerprint"] for relay in public["relays"]], [guard, middle, exit_relay])
        self.assertEqual([relay["name"] for relay in public["relays"]], ["Guard", "Middle", ""])
        self.assertEqual(building["relays"], [])
        self.assertFalse(internal["public_path"])

    def test_bad_reply_does_not_partially_succeed(self):
        for payload in (b"250+circuit-status=\r\n123 BUILT\r\n", b"250 OK", b"bad\r\n"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                gateway.control_reply(BytesIO(payload))

    def test_new_circuit_requests_newnym_only_after_bootstrap(self):
        with patch.object(gateway, "saved_policy", return_value={"mode": "all"}):
            with patch.object(gateway, "tor_command", side_effect=[
                ["status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done", "OK"], ["OK"],
            ]) as command:
                self.assertIn("future connections", gateway.new_circuit()["message"])
                self.assertEqual(command.call_args_list, [
                    call("GETINFO status/bootstrap-phase"), call("SIGNAL NEWNYM"),
                ])
            with patch.object(gateway, "tor_command", return_value=[
                "status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=10 TAG=conn", "OK",
            ]) as command, self.assertRaises(ValueError):
                try:
                    gateway.new_circuit()
                finally:
                    command.assert_called_once_with("GETINFO status/bootstrap-phase")

    def test_journal_is_limited_to_gateway_services(self):
        with patch.object(gateway, "run", return_value=SimpleNamespace(stdout="tor output")) as run:
            self.assertEqual(gateway.service_logs(), {"logs": "tor output"})
            run.assert_called_once_with(gateway.JOURNALCTL, "--no-pager", "--quiet", "--utc",
                                        "--output=short-iso", "--lines=120", "--unit",
                                        gateway.SERVICE, "--unit", gateway.FIREWALL_SERVICE)
