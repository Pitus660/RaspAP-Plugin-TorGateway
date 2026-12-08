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
        <?php
        $exits = $data['exits'] ?? [];
        $featured = $data['featured'] ?? [];
        $exitCountries = [];
        foreach ($featured as $circuit) {
            $country = $circuit['relays'][array_key_last($circuit['relays'])]['country'] ?? null;
            $exitCountries[$country ?? ''] = true;
        }
        $countryName = static fn (?string $code): string => $code === null ? 'Unknown country'
            : '<span data-tor-country="' . $escape($code) . '">' . $escape($code) . '</span>';
        $drawRelay = static function (array $relay, string $role) use ($escape, $countryName): void {
            ?>
            <li<?= $role === 'Exit relay' ? ' class="tor-exit-hop"' : '' ?>>
              <span class="d-block small text-muted"><?= $escape($role) ?></span>
              <strong><?= $countryName($relay['country'] ?? null) ?></strong>
              <?php if ($relay['addresses']): ?>
                <code class="d-block tor-relay-address"><?= $escape(implode(' · ', $relay['addresses'])) ?></code>
              <?php endif; ?>
              <span class="small text-muted" title="<?= $escape($relay['fingerprint']) ?>"><?= $escape($relay['name'] ?: $relay['fingerprint']) ?></span>
            </li>
            <?php
        };
        ?>
        <style>
          #tor-circuits .tor-path { list-style: none; padding-left: 1.35rem; margin: .75rem 0 0 .2rem; }
          #tor-circuits .tor-path li { position: relative; padding: 0 0 1rem .9rem; border-left: 2px solid var(--bs-border-color, #b9bec5); overflow-wrap: anywhere; }
          #tor-circuits .tor-path li:last-child { padding-bottom: 0; border-left-color: transparent; }
          #tor-circuits .tor-path li::before { position: absolute; left: -.43rem; top: .35rem; width: .73rem; height: .73rem; border: 2px solid var(--bs-secondary-color, #697384); border-radius: 50%; background: var(--bs-body-bg, #fff); content: ""; }
          #tor-circuits .tor-path .tor-exit-hop::before { border-color: var(--bs-success, #198754); background: var(--bs-success, #198754); }
          #tor-circuits .tor-exit-hop strong { color: var(--bs-success-text-emphasis, #137044); }
          #tor-circuits .tor-relay-address { color: var(--bs-secondary-color, #697384); }
        </style>
        <section id="tor-circuits">
          <?php if ($featured): ?>
            <div class="border border-success rounded p-3 mb-3">
              <h2 class="h6 mb-2"><?= $data['in_use'] ? 'Exit countries in use' : 'Exit countries ready' ?></h2>
              <div class="d-flex flex-wrap gap-3 align-items-center fs-5">
                <?php foreach (array_keys($exitCountries) as $code): ?>
                  <strong><?= $countryName($code !== '' ? $code : null) ?></strong>
                <?php endforeach; ?>
              </div>
            </div>
          <?php elseif ($data['issue'] === null && $data['progress'] === 100): ?>
            <p>No exit circuit is ready yet. Open a site from a device using Tor and refresh this tab.</p>
          <?php endif; ?>
          <?php foreach ($exits as $index => $circuit): ?>
            <?php $last = array_key_last($circuit['relays']); ?>
            <details class="border rounded p-3 mb-2" <?= $index === 0 ? 'open' : '' ?>>
              <summary>
                <strong><?= $countryName($circuit['relays'][$last]['country']) ?></strong>
                <span class="badge bg-<?= $circuit['streams'] ? 'success' : 'secondary' ?> ms-2"><?= $circuit['streams'] ? 'In use' : 'Ready' ?></span>
                <span class="small text-muted ms-2">Circuit #<?= $escape($circuit['id']) ?></span>
              </summary>
              <ol class="tor-path">
                <li><strong>This gateway</strong></li>
                <?php foreach ($circuit['relays'] as $position => $relay): ?>
                  <?php $drawRelay($relay, match ($position) { 0 => 'Guard relay', $last => 'Exit relay', default => 'Middle relay' }); ?>
                <?php endforeach; ?>
                <li><strong>Public internet</strong></li>
              </ol>
            </details>
          <?php endforeach; ?>
          <?php $other = array_filter($data['circuits'], static fn ($circuit) => !$circuit['public_path'] || $circuit['status'] !== 'BUILT'); ?>
          <?php if ($other): ?>
            <details class="mt-3">
              <summary>Other circuits (<?= count($other) ?>)</summary>
              <?php foreach ($other as $circuit): ?>
                <details class="border rounded p-3 mt-2">
                  <summary>Circuit #<?= $escape($circuit['id']) ?> · <?= $escape($circuit['status']) ?> <?= $escape($circuit['purpose']) ?></summary>
                  <?php if ($circuit['relays']): ?>
                    <ol class="tor-path">
                      <?php foreach ($circuit['relays'] as $position => $relay): ?>
                        <?php $drawRelay($relay, 'Hop ' . ($position + 1)); ?>
                      <?php endforeach; ?>
                    </ol>
                  <?php endif; ?>
                </details>
              <?php endforeach; ?>
            </details>
          <?php endif; ?>
        </section>
        <script>
          (() => {
            const names = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['en'], { type: 'region' }) : null;
            for (const label of document.querySelectorAll('#tor-circuits [data-tor-country]')) {
              const code = label.dataset.torCountry;
              if (!/^[A-Z]{2}$/.test(code)) continue;
              const name = names?.of(code);
              label.textContent = String.fromCodePoint(...Array.from(code, letter => letter.charCodeAt(0) + 127397))
                + ' ' + (name || code);
            }
          })();
        </script>
      <?php elseif ($tab === 'logs'): ?>
        <section id="tor-journal" data-route="<?= $escape($logsUrl) ?>">
          <style>
            #tor-journal .tor-log-row { display: grid; grid-template-columns: 10rem 6rem 6rem minmax(0, 1fr); gap: .5rem; align-items: start; }
            #tor-journal .tor-log-message { white-space: pre-wrap; overflow-wrap: anywhere; }
            #tor-journal .tor-log-entry:nth-child(even) { background: var(--bs-tertiary-bg, rgba(127, 127, 127, .08)); }
            @media (max-width: 767.98px) {
              #tor-journal .tor-log-row { grid-template-columns: 1fr auto auto; }
              #tor-journal .tor-log-message { grid-column: 1 / -1; }
            }
          </style>
          <form class="d-flex flex-wrap align-items-end gap-3 mb-3">
            <div><label class="form-label" for="tor-log-lines">Recent entries</label>
              <input class="form-control" type="number" id="tor-log-lines" min="1" max="500" value="100" required></div>
            <div><label class="form-label" for="tor-log-filter">Filter logs</label>
              <input class="form-control" type="search" id="tor-log-filter" placeholder="Search messages or levels"></div>
            <div><label class="form-label" for="tor-log-service">Service</label>
              <select class="form-select" id="tor-log-service"><option value="">All services</option><option>Tor Gateway</option><option>Firewall</option></select></div>
            <div class="form-check form-switch mb-2">
              <input class="form-check-input" id="tor-log-live" type="checkbox" role="switch">
              <label class="form-check-label" for="tor-log-live">Live refresh</label>
            </div>
            <button class="btn btn-outline-secondary" type="submit">Refresh</button>
          </form>
          <p class="small text-muted mb-2" id="tor-log-status" role="status"></p>
          <div class="border rounded">
            <div class="tor-log-row d-none d-md-grid px-3 py-2 border-bottom small fw-semibold" aria-hidden="true">
              <span>Local time</span><span>Level</span><span>Service</span><span>Message</span>
            </div>
            <ol class="list-unstyled overflow-auto mb-0" style="max-height: 55vh" id="tor-log-output" tabindex="0" aria-label="Tor and firewall logs"></ol>
          </div>
          <template id="tor-journal-data"><?= $escape(json_encode($data ?? ['entries' => []], JSON_INVALID_UTF8_SUBSTITUTE)) ?></template>
        </section>
        <script>
          (() => {
            const panel = document.getElementById('tor-journal');
            const form = panel.querySelector('form');
            const lines = panel.querySelector('#tor-log-lines');
            const filter = panel.querySelector('#tor-log-filter');
            const source = panel.querySelector('#tor-log-service');
            const live = panel.querySelector('#tor-log-live');
            const output = panel.querySelector('#tor-log-output');
            const status = panel.querySelector('#tor-log-status');
            const levels = [
              ['Emergency', 'danger'], ['Alert', 'danger'], ['Critical', 'danger'], ['Error', 'danger'],
              ['Warning', 'warning text-dark'], ['Notice', 'info text-dark'], ['Info', 'secondary'], ['Debug', 'secondary']
            ];
            const time = new Intl.DateTimeFormat('en-GB', { dateStyle: 'short', timeStyle: 'medium' });
            let entries = JSON.parse(panel.querySelector('#tor-journal-data').content.textContent).entries;
            let snapshot;
            let timer;
            let request;

            function render() {
              const query = filter.value.trim().toLowerCase();
              const matching = entries.filter(entry =>
                (!source.value || source.value === entry.service) &&
                [entry.message, levels[entry.priority]?.[0] ?? ''].some(value => value.toLowerCase().includes(query))
              );
              const next = JSON.stringify(matching);
              if (next !== snapshot) {
                const atEnd = output.scrollHeight - output.scrollTop - output.clientHeight < 16;
                const rows = document.createDocumentFragment();
                for (const entry of matching) {
                  const row = document.createElement('li');
                  row.className = 'tor-log-row tor-log-entry border-bottom px-3 py-2';
                  const stamp = document.createElement('time');
                  stamp.className = 'small text-muted text-nowrap';
                  stamp.textContent = entry.timestamp === null ? '—' : time.format(entry.timestamp);
                  if (entry.timestamp !== null) stamp.dateTime = new Date(entry.timestamp).toISOString();
                  const level = document.createElement('span');
                  const [label, color] = levels[entry.priority] || ['—', 'secondary'];
                  level.className = `badge align-self-start bg-${color}`;
                  level.style.justifySelf = 'start';
                  level.textContent = label;
                  const service = document.createElement('span');
                  service.className = 'small text-muted';
                  service.textContent = entry.service;
                  const message = document.createElement('span');
                  message.className = 'tor-log-message font-monospace small';
                  message.textContent = entry.message;
                  row.append(stamp, level, service, message);
                  rows.append(row);
                }
                if (!matching.length) {
                  const empty = document.createElement('li');
                  empty.className = 'p-3 text-muted';
                  empty.textContent = entries.length ? 'No entries match these filters.' : 'No journal entries yet.';
                  rows.append(empty);
                }
                output.replaceChildren(rows);
                if (atEnd && !query && !source.value) output.scrollTop = output.scrollHeight;
                snapshot = next;
              }
              const count = matching.length === entries.length ? entries.length : `${matching.length} of ${entries.length}`;
              status.textContent = `${count} ${entries.length === 1 ? 'entry' : 'entries'}${live.checked ? ' · Live' : ''}`;
            }

            function cancel() {
              clearTimeout(timer);
              request?.abort();
            }

            async function refresh() {
              cancel();
              if (!form.reportValidity()) return;
              const pending = new AbortController();
              request = pending;
              const url = new URL(panel.dataset.route, window.location.href);
              url.searchParams.set('journal', '1');
              url.searchParams.set('lines', lines.value);
              try {
                const response = await fetch(url, { signal: pending.signal, cache: 'no-store' });
                const page = new DOMParser().parseFromString(await response.text(), 'text/html');
                const payload = page.getElementById('tor-journal-data');
                if (!response.ok || !payload) throw new Error('Could not load logs. Check that you are still signed in.');
                const result = JSON.parse(payload.content.textContent);
                if (result.error) throw new Error(result.error);
                if (!Array.isArray(result.entries)) throw new Error('Could not read log entries.');
                if (pending.signal.aborted) return;
                entries = result.entries;
                render();
              } catch (error) {
                if (!pending.signal.aborted) status.textContent = error.message || 'Could not load logs.';
              } finally {
                if (live.checked && !pending.signal.aborted) timer = setTimeout(refresh, 3000);
              }
            }

            form.addEventListener('submit', event => { event.preventDefault(); refresh(); });
            filter.addEventListener('input', render);
            source.addEventListener('change', render);
            live.addEventListener('change', () => { if (live.checked) refresh(); else { cancel(); render(); } });
            window.addEventListener('pagehide', cancel);
            render();
          })();
        </script>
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
