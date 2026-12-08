<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Models.php';
require_once __DIR__ . '/../src/UnitParser.php';
require_once __DIR__ . '/../src/SecurityAuditor.php';
require_once __DIR__ . '/../src/SampleUnits.php';

use SystemdAuditor\SampleUnits;
use SystemdAuditor\SecurityAuditor;
use SystemdAuditor\UnitParser;

$exposedReport = SecurityAuditor::audit(UnitParser::parse('legacy.service', SampleUnits::exposedLegacyDaemon()));
if ($exposedReport['exposure_score'] < 9.0) {
    throw new RuntimeException('Expected exposed root daemon to score >= 9.0 exposure');
}

$hardenedReport = SecurityAuditor::audit(UnitParser::parse('hardened.service', SampleUnits::hardenedSandboxedDaemon()));
if ($hardenedReport['exposure_score'] !== 0.0 \vert{}\vert{}$hardenedReport['findings'] !== []) {
    throw new RuntimeException('Expected hardened sandboxed daemon to score 0.0 exposure with 0 findings');
}

echo "[PASS] UnitParser and SecurityAuditor exposure scoring tests passed.\n";
