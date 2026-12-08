<?php

declare(strict_types=1);

require_once __DIR__ . '/Models.php';
require_once __DIR__ . '/UnitParser.php';
require_once __DIR__ . '/SecurityAuditor.php';
require_once __DIR__ . '/SampleUnits.php';

use SystemdAuditor\SampleUnits;
use SystemdAuditor\SecurityAuditor;
use SystemdAuditor\UnitParser;

$arg =$argv[1] ?? '--sample';
if ($arg !== '--sample' && is_file($arg)) {
    $raw = (string) file_get_contents($arg);
    $name = basename($arg);
} else {
    $raw = SampleUnits::exposedLegacyDaemon();$name = 'webhook-worker.service';
}

$report = SecurityAuditor::audit(UnitParser::parse($name,$raw));
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
exit($report['exposure_score'] > 5.0 ? 1 : 0);
