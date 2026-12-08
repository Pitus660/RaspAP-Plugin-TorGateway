<?php

declare(strict_types=1);

namespace RaspAP\Plugins\TorGateway;

use RaspAP\Auth\HTTPAuth;
use RaspAP\Plugins\PluginInterface;
use RaspAP\Tokens\CSRF;
use RaspAP\UI\Sidebar;
use RuntimeException;

if (!interface_exists(PluginInterface::class)) {
    http_response_code(404);
    return;
}

final class TorGateway implements PluginInterface
{
    private const ROUTE = 'plugin__TorGateway';
    private const REPOSITORY = 'https://github.com/Pitus660/RaspAP-Plugin-TorGateway';
    private const MANIFEST = 'https://raw.githubusercontent.com/Pitus660/RaspAP-Plugin-TorGateway/main/manifest.json';
    private const WORKER = '/usr/local/share/raspap-tor-gateway/current/libexec/gateway.py';
    private const UPDATE = '/usr/local/libexec/raspap-tor-gateway-update';

    public function initialize(Sidebar $sidebar): void
    {
        $sidebar->addItem('Tor Gateway', 'fas fa-user-shield', self::ROUTE, 67);
    }

    public function handlePageAction(string $page): bool
    {
        if ($page !== '/' . self::ROUTE) {
            return false;
        }
        $route = self::ROUTE;
        $repository = self::REPOSITORY;
        $tab = $_GET['tab'] ?? 'routing';
        if (!in_array($tab, ['routing', 'circuits', 'logs', 'about'], true)) {
            $tab = 'routing';
        }
        $auth = RASPI_AUTH_ENABLED ? new HTTPAuth() : null;
        $canView = $auth !== null && $auth->isLogged();
        $isAdmin = $canView && (!method_exists($auth, 'isNonPrivileged') || !$auth->isNonPrivileged());
        $canChange = $isAdmin && !RASPI_MONITOR_ENABLED;
        $installed = self::version((string) file_get_contents(__DIR__ . '/manifest.json'));
        $remote = $data = $notice = $error = null;

        try {
            if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
                if (!$canChange || !is_string($_POST['csrf_token'] ?? null) || !CSRF::verify()) {
                    throw new RuntimeException('This action was not authorized.');
                }
                $operation = $_POST['operation'] ?? null;
                if ($tab === 'routing' && $operation === 'save') {
                    $mode = $_POST['mode'] ?? null;
                    $clients = $_POST['clients'] ?? [];
                    $tailnet = $_POST['tailnet'] ?? '';
                    if (!is_string($mode) || !is_array($clients) || count($clients) > 256
                        || !is_string($tailnet) || strlen($tailnet) > 2048) {
                        throw new RuntimeException('Invalid routing settings.');
                    }
                    $notice = self::worker([
                        'action' => 'save', 'mode' => $mode, 'clients' => array_values($clients),
                        'tailnet' => preg_split('/[\s,]+/', trim($tailnet), -1, PREG_SPLIT_NO_EMPTY),
                    ])['message'];
                } elseif ($tab === 'circuits' && $operation === 'new-circuit') {
                    $notice = self::worker(['action' => 'new-circuit'])['message'];
                } elseif ($tab === 'about' && $operation === 'update') {
                    [$code, $output] = self::execute(['/usr/bin/sudo', '-n', self::UPDATE]);
                    if ($code !== 0) {
                        throw new RuntimeException($output ?: 'The update could not be completed.');
                    }
                    $notice = $output . ' Reload to use the installed version.';
                } else {
                    throw new RuntimeException('Unknown action.');
                }
            }
        } catch (RuntimeException $exception) {
            $error = $exception->getMessage();
        }

        $viewAction = match ($tab) {
            'routing' => $canView ? 'status' : null,
            'circuits', 'logs' => $isAdmin ? $tab : null,
            default => null,
        };
        $journalRequest = $tab === 'logs' && $isAdmin && ($_GET['journal'] ?? null) === '1';
        if ($viewAction !== null) {
            try {
                $request = ['action' => $viewAction];
                if ($viewAction === 'logs') {
                    $limit = filter_var($_GET['lines'] ?? 100, FILTER_VALIDATE_INT, [
                        'options' => ['min_range' => 1, 'max_range' => 500],
                    ]);
                    if ($limit === false) {
                        throw new RuntimeException('Choose between 1 and 500 journal entries.');
                    }
                    $request['limit'] = $limit;
                }
                $data = self::worker($request);
            } catch (RuntimeException $exception) {
                $error ??= $exception->getMessage();
            }
        }
        if ($journalRequest) {
            $json = json_encode($error === null ? $data : ['error' => $error], JSON_INVALID_UTF8_SUBSTITUTE);
            echo '<template id="tor-journal-data">' . htmlspecialchars($json, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</template>';
            return true;
        }
        if ($canView && $tab === 'about') {
            try {
                [$code, $manifest] = self::execute([
                    '/usr/bin/curl', '--disable', '--proto', '=https', '--fail', '--silent',
                    '--max-time', '4', '--max-filesize', '32768', self::MANIFEST,
                ]);
                $remote = $code === 0 ? self::version($manifest) : null;
            } catch (RuntimeException $exception) {
                $error ??= $exception->getMessage();
            }
        }
        echo $this->renderTemplate('main', compact(
            'route', 'repository', 'tab', 'canView', 'isAdmin', 'canChange', 'data', 'notice', 'error', 'installed', 'remote'
        ));
        return true;
    }

    public function renderTemplate(string $templateName, array $__data = []): string
    {
        if ($templateName !== 'main') {
            return '';
        }
        extract($__data, EXTR_SKIP);
        ob_start();
        require __DIR__ . '/templates/main.php';
        return ob_get_clean();
    }

    private static function worker(array $request): array
    {
        [$code, $output] = self::execute(
            ['/usr/bin/sudo', '-n', '/usr/bin/python3', '-I', self::WORKER, 'web'],
            json_encode($request, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR)
        );
        $data = json_decode($output, true);
        if ($code !== 0 || !is_array($data)) {
            throw new RuntimeException($data['error'] ?? 'Tor Gateway is unavailable. Check the host installation.');
        }
        return $data;
    }

    private static function execute(array $command, string $input = ''): array
    {
        $pipes = [];
        $process = @proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
        if (!is_resource($process)) {
            throw new RuntimeException('Could not start the host command.');
        }
        if ($input !== '') {
            @fwrite($pipes[0], $input);
        }
        fclose($pipes[0]);
        $output = trim((string) stream_get_contents($pipes[1]));
        fclose($pipes[1]);
        return [proc_close($process), $output];
    }

    private static function version(string $manifest): ?string
    {
        $version = json_decode($manifest, true)['version'] ?? null;
        return is_string($version) && preg_match('/\Av?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z/', $version)
            ? ltrim($version, 'v') : null;
    }
}
