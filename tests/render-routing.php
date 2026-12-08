<?php

declare(strict_types=1);

namespace RaspAP\Tokens {
    final class CSRF
    {
        public static function hiddenField(): string
        {
            return '<input type="hidden" name="csrf_token" value="test">';
        }
    }
}

namespace {
    function renderTab(string $tab, array $data): string
    {
        $route = 'plugin__TorGateway';
        $canView = $isAdmin = $canChange = true;
        $error = $notice = null;
        ob_start();
        require __DIR__ . '/../templates/main.php';
        return ob_get_clean();
    }

    function routing(string $mode): array
    {
        $data = [
            'policy' => ['mode' => $mode, 'tailnet' => []],
            'state' => 'Connected', 'interface' => 'wlan0', 'issue' => null, 'loaded' => true,
            'devices' => [
                ['mac' => '02:00:00:00:00:01', 'name' => 'Phone', 'selected' => true, 'address' => '', 'connected' => true],
                ['mac' => '02:00:00:00:00:02', 'name' => 'Laptop', 'selected' => false, 'address' => '', 'connected' => true],
            ],
        ];
        preg_match_all('/<input[^>]+name="clients\[\]"[^>]*>/', renderTab('routing', $data), $matches);
        return array_map(static fn (string $input): array => [
            (bool) preg_match('/\bchecked\s*(?:disabled)?\s*>$/', $input),
            (bool) preg_match('/\bdisabled\s*>$/', $input),
        ], $matches[0]);
    }

    $expected = [
        'all' => [[true, true], [true, true]],
        'selected' => [[true, false], [false, false]],
        'off' => [[false, true], [false, true]],
    ];
    foreach ($expected as $mode => $checkboxes) {
        if (routing($mode) !== $checkboxes) {
            fwrite(STDERR, "Incorrect routing checkbox state in $mode mode.\n");
            exit(1);
        }
    }

    $relay = static fn (string $name, string $country, string $address): array => [
        'name' => $name, 'country' => $country, 'addresses' => [$address], 'fingerprint' => str_repeat('A', 40),
    ];
    $exit = [
        'id' => '5', 'status' => 'BUILT', 'public_path' => true, 'streams' => 2,
        'relays' => [$relay('Guard', 'DE', '192.0.2.1'), $relay('Middle', 'SE', '192.0.2.2'), $relay('Exit', 'NL', '192.0.2.3')],
    ];
    $circuits = renderTab('circuits', [
        'progress' => 100, 'issue' => null, 'circuits' => [$exit], 'featured' => [$exit], 'exits' => [$exit], 'in_use' => true,
    ]);
    if (!preg_match('/Exit countries in use.*?data-tor-country="NL".*?Guard relay.*?Middle relay.*?Exit relay.*?192\.0\.2\.3/s', $circuits)) {
        fwrite(STDERR, "The circuit view did not highlight the exit and render the relays in order.\n");
        exit(1);
    }

    $logs = renderTab('logs', ['entries' => [[
        'timestamp' => 1796687480100, 'priority' => 4, 'service' => 'Firewall', 'message' => '</template><script>bad</script>',
    ]]]);
    if (!str_contains($logs, '&lt;\/template&gt;&lt;script&gt;bad&lt;\/script&gt;') || !str_contains($logs, 'Live refresh')) {
        fwrite(STDERR, "The journal view did not escape the log content or render its controls.\n");
        exit(1);
    }
}
