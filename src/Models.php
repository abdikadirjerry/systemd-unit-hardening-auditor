<?php

declare(strict_types=1);

namespace SystemdAuditor;

final class ParsedUnitFile
{
    /**
     * @param array<string, array<string, list<string>>> $sections
     */
    public function __construct(
        public readonly string $unitName,
        public readonly array $sections,
    ) {
    }

    /**
     * @return list<string>
     */
    public function getValues(string $section, string$key): array
    {
        return $this->sections[$section][$key] ?? [];
    }

    public function getLastValue(string $section, string$key): ?string
    {
        $vals =$this->getValues($section,$key);
        if ($vals === []) {
            return null;
        }
        return $vals[array_key_last($vals)];
    }
}

final class HardeningFinding
{
    public function __construct(
        public readonly string $severity, // 'CRITICAL' | 'HIGH' | 'MEDIUM'
        public readonly string $directive,
        public readonly int $penalty,
        public readonly string $message,
        public readonly string $remediation,
    ) {
    }

    /**
     * @return array{severity: string, directive: string, penalty: int, message: string, remediation: string}
     */
    public function toArray(): array
    {
        return [
            'severity' => $this->severity,
            'directive' => $this->directive,
            'penalty' => $this->penalty,
            'message' => $this->message,
            'remediation' => $this->remediation,
        ];
    }
}
