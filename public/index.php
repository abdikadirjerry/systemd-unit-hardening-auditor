<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Models.php';
require_once __DIR__ . '/../src/UnitParser.php';
require_once __DIR__ . '/../src/SecurityAuditor.php';
require_once __DIR__ . '/../src/SampleUnits.php';

use SystemdAuditor\SampleUnits;
use SystemdAuditor\SecurityAuditor;
use SystemdAuditor\UnitParser;

$preset =$_GET['preset'] ?? '';
if ($preset === 'hardened') {
    $unitContent = SampleUnits::hardenedSandboxedDaemon();$unitName = 'edge-collector.service';
} elseif (isset($_POST['unit_content']) && is_string($_POST['unit_content'])) {
    $unitContent =$_POST['unit_content'];
    $unitName = trim((string) ($_POST['unit_name'] ?? 'custom-app.service')) ?: 'custom-app.service';
} else {
    $unitContent = SampleUnits::exposedLegacyDaemon();$unitName = 'webhook-worker.service';
}

$parsed = UnitParser::parse($unitName,$unitContent);
$report = SecurityAuditor::audit($parsed);

if (($_GET['format'] ?? '') === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

$score = $report['exposure_score'];$scoreColor = $score <= 2.0 ? '#34d399' : ($score <= 5.5 ? '#fbbf24' : '#fb7185');
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>UnitShield // systemd Service Security Sandbox &amp; Hardening Auditor</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { background: #050a08; color: #ecfdf5; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .topbar { background: #030705; border-bottom: 2px solid #34d399; padding: 1rem 2rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; }
    .brand { font-weight: 800; font-size: 1.05rem; letter-spacing: 0.05em; }
    .brand span { color: #34d399; }
    .container { max-width: 1360px; margin: 0 auto; padding: 1.5rem 2rem 3rem; display: flex; flex-direction: column; gap: 1.4rem; }
    .kpi-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; }
    .card { background: #0c1713; border: 1px solid #1b332a; border-radius: 12px; padding: 1.2rem; }
    .kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.07em; color: #94a3b8; }
    .kpi-val { font-family: ui-monospace, monospace; font-size: 1.45rem; font-weight: 800; margin-top: 0.25rem; }
    .workspace { display: grid; grid-template-columns: 1fr 1.2fr; gap: 1.25rem; }
    textarea, pre { width: 100%; background: #050a08; border: 1px solid #224236; color: #d1fae5; border-radius: 8px; padding: 0.85rem; font-family: ui-monospace, monospace; font-size: 0.78rem; line-height: 1.5; }
    textarea { height: 290px; }
    .btn { border: none; border-radius: 7px; padding: 0.52rem 0.9rem; font-size: 0.78rem; font-weight: 800; cursor: pointer; text-decoration: none; display: inline-block; }
    .btn-mint { background: #34d399; color: #050a08; }
    .btn-outline { background: transparent; border: 1px solid #2b5445; color: #a7f3d0; }
    .finding { border-radius: 8px; padding: 0.7rem 0.85rem; margin-bottom: 0.55rem; font-size: 0.8rem; border-left: 4px solid; background: #050a08; }
    .sev-CRITICAL { border-color: #fb7185; color: #ffe4e6; }
    .sev-HIGH { border-color: #fbbf24; color: #fef3c7; }
    .sev-MEDIUM { border-color: #38bdf8; color: #e0f2fe; }
    @media (max-width: 960px) { .kpi-grid { grid-template-columns: 1fr; } .workspace { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">UNIT<span>SHIELD</span> // STATELESS SYSTEMD SERVICE SANDBOX &amp; PRIVILEGE AUDITOR</div>
    <div style="display:flex; gap:0.6rem;">
      <a href="?preset=exposed" class="btn btn-outline">Load Exposed Root Unit</a>
      <a href="?preset=hardened" class="btn btn-outline">Load Sandboxed Unit</a>
    </div>
  </header>

  <main class="container">
    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Exposure Index (0.0 Safe &ndash; 10.0 Unsafe)</div>
        <div class="kpi-val" style="color: <?= $scoreColor ?>;"><?= number_format($score, 1) ?> / 10.0</div>
      </div>
      <div class="card">
        <div class="kpi-label">Sandbox Posture Grade</div>
        <div class="kpi-val" style="color: <?= $scoreColor ?>;"><?= htmlspecialchars($report['hardening_grade'], ENT_QUOTES, 'UTF-8') ?></div>
      </div>
      <div class="card">
        <div class="kpi-label">Missing Hardening Directives</div>
        <div class="kpi-val" style="color: #fbbf24;"><?= count($report['findings']) ?> findings</div>
      </div>
    </section>

    <section class="workspace">
      <div class="card">
        <h2 style="font-size:0.95rem; margin-bottom:0.6rem;">systemd Unit File Input (<code><?= htmlspecialchars($unitName, ENT_QUOTES, 'UTF-8') ?></code>)</h2>
        <form method="POST">
          <input type="hidden" name="unit_name" value="<?= htmlspecialchars($unitName, ENT_QUOTES, 'UTF-8') ?>" />
          <textarea name="unit_content"><?= htmlspecialchars($unitContent, ENT_QUOTES, 'UTF-8') ?></textarea>
          <div style="margin-top:0.75rem;">
            <button type="submit" class="btn btn-mint">Audit Sandbox Privileges</button>
          </div>
        </form>

        <h3 style="font-size:0.85rem; margin:1.1rem 0 0.5rem; color:#34d399;">Auto-Generated Drop-In Override (<code>override.conf</code>)</h3>
        <pre><?= htmlspecialchars($report['hardened_dropin'], ENT_QUOTES, 'UTF-8') ?></pre>
      </div>

      <div class="card">
        <h2 style="font-size:0.95rem; margin-bottom:0.75rem;">Privilege &amp; Namespace Audit Findings</h2>
        <?php if ($report['findings'] === []): ?>
          <p style="color:#34d399; font-size:0.86rem;">Zero sandbox gaps detected — service enforces strict privilege isolation.</p>
        <?php else: ?>
          <?php foreach ($report['findings'] as$f): ?>
            <div class="finding sev-<?= htmlspecialchars($f['severity'], ENT_QUOTES, 'UTF-8') ?>">
              <strong>[<?= htmlspecialchars($f['severity'], ENT_QUOTES, 'UTF-8') ?> :: <?= htmlspecialchars($f['directive'], ENT_QUOTES, 'UTF-8') ?>]</strong>
              (+<?= $f['penalty'] ?> pts) — <?= htmlspecialchars($f['message'], ENT_QUOTES, 'UTF-8') ?>
              <div style="margin-top:0.25rem; font-family:ui-monospace,monospace; font-size:0.74rem; color:#34d399;">
                Fix: <?= htmlspecialchars($f['remediation'], ENT_QUOTES, 'UTF-8') ?>
              </div>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </section>
  </main>
</body>
</html>
