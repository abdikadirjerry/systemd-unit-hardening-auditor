<?php

declare(strict_types=1);

namespace SystemdAuditor;

final class UnitParser
{
    public static function parse(string $unitName, string$rawContent): ParsedUnitFile
    {
        $lines = preg_split('/\R/',$rawContent) ?: [];
        /** @var array<string, array<string, list<string>>> $sections */
        $sections = [];$currentSection = 'Unit';

        foreach ($lines as$rawLine) {
            $trimmed = trim($rawLine);
            if ($trimmed === '' || str_starts_with($trimmed, '#') \vert{}\vert{} str_starts_with($trimmed, ';')) {
                continue;
            }

            if (preg_match('/^\[([A-Za-z0-9_-]+)\]$/', $trimmed,$m) === 1) {
                $currentSection =$m[1];
                $sections[$currentSection] ??= [];
                continue;
            }

            if (!str_contains($trimmed, '=')) {
                continue;
            }

            [$key, $val] = array_map('trim', explode('=',$trimmed, 2));
            if ($key === '') {
                continue;
            }

            $sections[$currentSection][$key] ??= [];
            $sections[$currentSection][$key][] =$val;
        }

        return new ParsedUnitFile($unitName,$sections);
    }
}
