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
    function routing(string $mode): array
    {
        $route = 'plugin__TorGateway';
        $tab = 'routing';
        $canView = $isAdmin = $canChange = true;
        $error = $notice = null;
        $data = [
            'policy' => ['mode' => $mode, 'tailnet' => []],
            'state' => 'Connected', 'interface' => 'wlan0', 'issue' => null, 'loaded' => true,
            'devices' => [
                ['mac' => '02:00:00:00:00:01', 'name' => 'Phone', 'selected' => true, 'address' => '', 'connected' => true],
                ['mac' => '02:00:00:00:00:02', 'name' => 'Laptop', 'selected' => false, 'address' => '', 'connected' => true],
            ],
        ];
        ob_start();
        require __DIR__ . '/../templates/main.php';
        preg_match_all('/<input[^>]+name="clients\[\]"[^>]*>/', ob_get_clean(), $matches);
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
}
