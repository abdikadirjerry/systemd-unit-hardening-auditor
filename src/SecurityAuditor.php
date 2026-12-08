<?php

declare(strict_types=1);

namespace SystemdAuditor;

final class SecurityAuditor
{
    /**
     * @return array{
     *   unit_name: string,
     *   exposure_score: float,
     *   hardening_grade: string,
     *   findings: list<array{severity: string, directive: string, penalty: int, message: string, remediation: string}>,
     *   hardened_dropin: string
     * }
     */
    public static function audit(ParsedUnitFile $unit): array
    {
        /** @var list<HardeningFinding> $findings */
        $findings = [];$dropinLines = ['[Service]'];

        $user =$unit->getLastValue('Service', 'User');
        $dynamicUser = strtolower((string)$unit->getLastValue('Service', 'DynamicUser'));
        if (($user === null \vert{}\vert{}$user === 'root' || $user === '0') && !in_array($dynamicUser, ['yes', 'true', '1'], true)) {
            $findings[] = new HardeningFinding( 'CRITICAL', 'User / DynamicUser', 25, 'Service executes with root privileges (no unprivileged User= or DynamicUser=yes configured).', 'DynamicUser=yes' );$dropinLines[] = 'DynamicUser=yes';
        }

        $noNewPrivs = strtolower((string)$unit->getLastValue('Service', 'NoNewPrivileges'));
        if (!in_array($noNewPrivs, ['yes', 'true', '1'], true)) {
            $findings[] = new HardeningFinding( 'HIGH', 'NoNewPrivileges', 15, 'Processes can gain additional privileges via SUID/SGID binaries or file capabilities.', 'NoNewPrivileges=yes' );$dropinLines[] = 'NoNewPrivileges=yes';
        }

        $protectSystem = strtolower((string)$unit->getLastValue('Service', 'ProtectSystem'));
        if (!in_array($protectSystem, ['strict', 'full'], true)) {
            $findings[] = new HardeningFinding( 'HIGH', 'ProtectSystem', 15, 'Host OS directories (/usr, /boot, /etc) remain writable by the service.', 'ProtectSystem=strict' );$dropinLines[] = 'ProtectSystem=strict';
        }

        $protectHome = strtolower((string)$unit->getLastValue('Service', 'ProtectHome'));
        if (!in_array($protectHome, ['yes', 'true', 'read-only', 'tmpfs'], true)) {
            $findings[] = new HardeningFinding( 'HIGH', 'ProtectHome', 12, 'User home directories (/home, /root, /run/user) are accessible inside the service mount namespace.', 'ProtectHome=yes' );$dropinLines[] = 'ProtectHome=yes';
        }

        $privateTmp = strtolower((string)$unit->getLastValue('Service', 'PrivateTmp'));
        if (!in_array($privateTmp, ['yes', 'true', '1'], true)) {
            $findings[] = new HardeningFinding( 'MEDIUM', 'PrivateTmp', 8, 'Service shares /tmp and /var/tmp with host processes, risking symlink or race attacks.', 'PrivateTmp=yes' );$dropinLines[] = 'PrivateTmp=yes';
        }

        $privateDevices = strtolower((string)$unit->getLastValue('Service', 'PrivateDevices'));
        if (!in_array($privateDevices, ['yes', 'true', '1'], true)) {
            $findings[] = new HardeningFinding( 'MEDIUM', 'PrivateDevices', 8, 'Physical device nodes in /dev are exposed to the service.', 'PrivateDevices=yes' );$dropinLines[] = 'PrivateDevices=yes';
        }

        $capBounding =$unit->getLastValue('Service', 'CapabilityBoundingSet');
        if ($capBounding === null) {
            $findings[] = new HardeningFinding( 'HIGH', 'CapabilityBoundingSet', 10, 'Linux capability bounding set is unrestricted.', 'CapabilityBoundingSet=' );$dropinLines[] = 'CapabilityBoundingSet=';
        }

        $syscallFilter =$unit->getValues('Service', 'SystemCallFilter');
        if ($syscallFilter === []) {
            $findings[] = new HardeningFinding( 'MEDIUM', 'SystemCallFilter', 7, 'No seccomp-bpf SystemCallFilter allowlist configured.', 'SystemCallFilter=@system-service' );$dropinLines[] = 'SystemCallFilter=@system-service';
        }

        $totalPenalty = array_sum(array_map(static fn(HardeningFinding$f): int => $f->penalty,$findings));
        $exposure = round(min(10.0,$totalPenalty / 10.0), 1);

        $grade = match (true) {$exposure <= 1.5 => 'SAFE (Hardened)',
            $exposure <= 4.5 => 'MODERATE',$exposure <= 7.0 => 'EXPOSED',
            default => 'UNSAFE (Root Exposed)',
        };

        if (count($dropinLines) === 1) {$dropinLines[] = '# Unit already satisfies all baseline sandbox directives!';
        }

        return [
            'unit_name' => $unit->unitName,
            'exposure_score' => $exposure,
            'hardening_grade' => $grade,
            'findings' => array_map(static fn(HardeningFinding $f): array => $f->toArray(),$findings),
            'hardened_dropin' => implode("\n", $dropinLines),
        ];
    }
}
