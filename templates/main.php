<?php

use RaspAP\Tokens\CSRF;

if (!isset($route, $tab, $canView, $canChange)) {
    http_response_code(404);
    return;
}

$escape = static fn ($value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$routingUrl = $route;
$aboutUrl = $routingUrl . '?tab=about';

?>
<div class="row"><div class="col-lg-12">
  <div class="card">
    <div class="card-header"><i class="fas fa-user-shield me-2" aria-hidden="true"></i>Tor Gateway</div>
    <div class="card-body">
      <ul class="nav nav-tabs mb-3">
        <li class="nav-item"><a class="nav-link <?= $tab === 'routing' ? 'active' : '' ?>" href="<?= $escape($routingUrl) ?>">Routing</a></li>
        <li class="nav-item"><a class="nav-link <?= $tab === 'about' ? 'active' : '' ?>" href="<?= $escape($aboutUrl) ?>">About</a></li>
      </ul>
      <?php if ($error !== null): ?><div class="alert alert-danger" role="alert"><?= $escape($error) ?></div><?php endif; ?>
      <?php if ($notice !== null): ?><div class="alert alert-success" role="status"><?= $escape($notice) ?></div><?php endif; ?>
      <?php if (!$canView): ?>
        <p>Sign in to view Tor Gateway.</p>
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
      <?php elseif ($data !== null): ?>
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
        <form method="post" action="<?= $escape($routingUrl) ?>">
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
                            aria-label="Use Tor for <?= $escape($device['name'] ?: $device['mac']) ?>" <?= $device['selected'] ? 'checked' : '' ?>></td>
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
        <p class="form-text mt-3 mb-0">Selected clients use Tor for Internet TCP and DNS. If Tor stops, Internet access for those clients is blocked.</p>
      <?php endif; ?>
    </div>
  </div>
</div></div>
