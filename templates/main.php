<?php

use RaspAP\Tokens\CSRF;

if (!isset($route, $tab, $canView, $isAdmin, $canChange)) {
    http_response_code(404);
    return;
}

$escape = static fn ($value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$routingUrl = $route;
$circuitsUrl = $routingUrl . '?tab=circuits';
$logsUrl = $routingUrl . '?tab=logs';
$aboutUrl = $routingUrl . '?tab=about';

?>
<div class="row"><div class="col-lg-12">
  <div class="card">
    <div class="card-header"><i class="fas fa-user-shield me-2" aria-hidden="true"></i>Tor Gateway</div>
    <div class="card-body">
      <ul class="nav nav-tabs mb-3">
        <li class="nav-item"><a class="nav-link <?= $tab === 'routing' ? 'active' : '' ?>" href="<?= $escape($routingUrl) ?>">Routing</a></li>
        <?php if ($isAdmin): ?>
          <li class="nav-item"><a class="nav-link <?= $tab === 'circuits' ? 'active' : '' ?>" href="<?= $escape($circuitsUrl) ?>">Circuits</a></li>
          <li class="nav-item"><a class="nav-link <?= $tab === 'logs' ? 'active' : '' ?>" href="<?= $escape($logsUrl) ?>">Logs</a></li>
        <?php endif; ?>
        <li class="nav-item"><a class="nav-link <?= $tab === 'about' ? 'active' : '' ?>" href="<?= $escape($aboutUrl) ?>">About</a></li>
      </ul>
      <?php if ($error !== null): ?><div class="alert alert-danger" role="alert"><?= $escape($error) ?></div><?php endif; ?>
      <?php if ($notice !== null): ?><div class="alert alert-success" role="status"><?= $escape($notice) ?></div><?php endif; ?>
      <?php if (!$canView): ?>
        <p>Sign in to view Tor Gateway.</p>
      <?php elseif (in_array($tab, ['circuits', 'logs'], true) && !$isAdmin): ?>
        <p>Administrator access is required.</p>
      <?php elseif ($tab === 'about'): ?>
        <dl class="row">
          <dt class="col-sm-3">Installed version</dt><dd class="col-sm-9"><?= $escape($installed ?? 'Unknown') ?></dd>
          <dt class="col-sm-3">Latest version</dt><dd class="col-sm-9"><?= $escape($remote ?? 'Could not check GitHub') ?></dd>
          <dt class="col-sm-3">Source</dt><dd class="col-sm-9"><a href="<?= $escape($repository) ?>">GitHub</a></dd>
        </dl>
        <?php if ($canChange && $installed !== null && $remote !== null && version_compare($remote, $installed, '>')): ?>
          <form method="post" action="<?= $escape($aboutUrl) ?>">
            <?= CSRF::hiddenField() ?>
            <button type="submit" class="btn btn-primary" name="operation" value="update">Install update</button>
          </form>
        <?php endif; ?>
      <?php elseif ($tab === 'circuits' && $data !== null): ?>
        <div class="d-flex flex-wrap gap-2 align-items-center mb-3">
          <a class="btn btn-outline-secondary" href="<?= $escape($circuitsUrl) ?>">Refresh circuits</a>
          <?php if ($canChange): ?>
            <form method="post" action="<?= $escape($circuitsUrl) ?>">
              <?= CSRF::hiddenField() ?>
              <button type="submit" class="btn btn-primary" name="operation" value="new-circuit"
                <?= $data['progress'] === 100 ? '' : 'disabled' ?>>Request new circuit</button>
            </form>
          <?php endif; ?>
        </div>
        <p class="form-text">The request applies to future Tor connections from all devices using the gateway. Existing connections keep their paths. Tor may reuse a relay.</p>
        <?php if ($data['issue'] !== null): ?>
          <div class="alert alert-secondary" role="status"><?= $escape($data['issue']) ?></div>
        <?php elseif ($data['progress'] !== 100): ?>
          <p role="status">Connecting to Tor<?= $data['progress'] !== null ? ' (' . $escape($data['progress']) . '%)' : '' ?>.</p>
        <?php endif; ?>
        <?php if ($data['circuits']): ?>
          <div class="table-responsive">
            <table class="table table-sm align-middle">
              <thead><tr><th scope="col">Circuit</th><th scope="col">Status</th><th scope="col">Purpose</th><th scope="col">Relays in path order</th></tr></thead>
              <tbody>
                <?php foreach ($data['circuits'] as $circuit): ?>
                  <tr>
                    <th scope="row">#<?= $escape($circuit['id']) ?></th>
                    <td><?= $escape($circuit['status']) ?></td>
                    <td><?= $escape($circuit['purpose'] ?: '—') ?></td>
                    <td>
                      <?php if ($circuit['relays']): ?>
                        <ul class="list-unstyled mb-0">
                          <?php foreach ($circuit['relays'] as $index => $relay): ?>
                            <?php $role = $circuit['public_path'] ? ['Guard', 'Middle', 'Exit'][$index] : 'Hop ' . ($index + 1); ?>
                            <li><span class="text-muted"><?= $escape($role) ?></span>
                              <?php if ($relay['name'] !== ''): ?><strong><?= $escape($relay['name']) ?></strong><?php endif; ?>
                              <code><?= $escape($relay['fingerprint']) ?></code></li>
                          <?php endforeach; ?>
                        </ul>
                      <?php else: ?>—<?php endif; ?>
                    </td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        <?php elseif ($data['issue'] === null && $data['progress'] === 100): ?>
          <p>No circuits are available yet. Open a site from a device using Tor and refresh this tab.</p>
        <?php endif; ?>
      <?php elseif ($tab === 'logs' && $data !== null): ?>
        <div class="d-flex flex-wrap gap-2 align-items-center mb-3">
          <a class="btn btn-outline-secondary" href="<?= $escape($logsUrl) ?>">Refresh logs</a>
          <span class="text-muted">Recent Tor Gateway and firewall messages (UTC)</span>
        </div>
        <?php if ($data['logs'] === ''): ?>
          <p>No messages in the service journal yet.</p>
        <?php else: ?>
          <pre class="border rounded p-3 text-wrap" tabindex="0" aria-label="Tor Gateway and firewall logs"><?= $escape($data['logs']) ?></pre>
        <?php endif; ?>
      <?php elseif ($tab === 'routing' && $data !== null): ?>
        <?php $policy = $data['policy']; ?>
        <div class="d-flex flex-wrap gap-2 align-items-center mb-3">
          <strong role="status"><?= $escape($data['state']) ?><?= $data['state'] === 'Connecting' && $data['progress'] !== null ? ' (' . $escape($data['progress']) . '%)' : '' ?></strong>
          <span class="text-muted">Hotspot <?= $escape($data['interface'] ?: 'unavailable') ?></span>
          <a class="btn btn-sm btn-outline-secondary" href="<?= $escape($routingUrl) ?>">Refresh status</a>
        </div>
        <?php if ($data['issue']): ?><div class="alert alert-warning"><?= $escape($data['issue']) ?></div><?php endif; ?>
        <?php if ($policy['mode'] !== 'off' && !$data['loaded']): ?>
          <div class="alert alert-danger">Tor routing is unverified. Reapply the settings before relying on it.</div>
        <?php endif; ?>
        <form method="post" action="<?= $escape($routingUrl) ?>" id="tor-routing-form">
          <?= CSRF::hiddenField() ?>
          <fieldset <?= $canChange ? '' : 'disabled' ?>>
            <div class="mb-3">
              <label class="form-label" for="tor-mode">Routing mode</label>
              <select class="form-select" id="tor-mode" name="mode">
                <?php foreach (['off' => 'Off', 'selected' => 'Selected devices', 'all' => 'All hotspot devices'] as $value => $label): ?>
                  <option value="<?= $escape($value) ?>" <?= $value === $policy['mode'] ? 'selected' : '' ?>><?= $escape($label) ?></option>
                <?php endforeach; ?>
              </select>
            </div>
            <h2 class="h5">Hotspot devices</h2>
            <p class="form-text">The checklist applies in Selected devices mode. A device that changes its Wi-Fi MAC needs to be selected again.</p>
            <?php if (!$data['devices']): ?>
              <p>Connect a device to the hotspot and refresh the page.</p>
            <?php else: ?>
              <div class="table-responsive">
                <table class="table table-sm align-middle">
                  <thead><tr><th scope="col">Use Tor</th><th scope="col">Device</th><th scope="col">IPv4</th><th scope="col">Wi-Fi</th></tr></thead>
                  <tbody>
                    <?php foreach ($data['devices'] as $device): ?>
                      <tr>
                        <td><input class="form-check-input" type="checkbox" name="clients[]" value="<?= $escape($device['mac']) ?>"
                            aria-label="Use Tor for <?= $escape($device['name'] ?: $device['mac']) ?>"
                            data-selected="<?= $device['selected'] ? '1' : '0' ?>"
                            <?= $policy['mode'] === 'all' || ($policy['mode'] === 'selected' && $device['selected']) ? 'checked' : '' ?>
                            <?= $policy['mode'] !== 'selected' || !$canChange ? 'disabled' : '' ?>></td>
                        <td><?= $escape($device['name'] ?: $device['mac']) ?>
                          <?php if ($device['name']): ?><small class="d-block text-muted"><?= $escape($device['mac']) ?></small><?php endif; ?></td>
                        <td><?= $escape($device['address'] ?: '—') ?></td>
                        <td><?= $device['connected'] ? 'Connected' : 'Offline' ?></td>
                      </tr>
                    <?php endforeach; ?>
                  </tbody>
                </table>
              </div>
            <?php endif; ?>
            <details class="mb-3" <?= $policy['tailnet'] ? 'open' : '' ?>>
              <summary>Tailscale exceptions</summary>
              <label class="form-label mt-2" for="tor-tailnet">Private IPv4 addresses or subnets</label>
              <textarea class="form-control" rows="2" id="tor-tailnet" name="tailnet" maxlength="2048"
                placeholder="192.168.1.0/24"><?= $escape(implode("\n", $policy['tailnet'])) ?></textarea>
              <div class="form-text">One destination per line. The router must already route these destinations through Tailscale.</div>
            </details>
            <?php if ($canChange): ?>
              <button type="submit" class="btn btn-primary" name="operation" value="save">Apply routing</button>
            <?php endif; ?>
          </fieldset>
        </form>
        <?php if ($canChange): ?>
          <script>
            (() => {
              const form = document.getElementById('tor-routing-form');
              const mode = form.querySelector('#tor-mode');
              const devices = form.querySelectorAll('input[name="clients[]"]');
              mode.addEventListener('change', () => {
                for (const device of devices) {
                  device.disabled = mode.value !== 'selected';
                  device.checked = mode.value === 'all' || (mode.value === 'selected' && device.dataset.selected === '1');
                }
              });
              for (const device of devices) {
                device.addEventListener('change', () => { device.dataset.selected = device.checked ? '1' : '0'; });
              }
            })();
          </script>
        <?php endif; ?>
        <p class="form-text mt-3 mb-0">Selected clients use Tor for Internet TCP and DNS. If Tor stops, Internet access for those clients is blocked.</p>
      <?php endif; ?>
    </div>
  </div>
</div></div>
