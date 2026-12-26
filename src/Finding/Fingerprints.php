<?php
// PluginProof, a security scanner for Moodle plugins.
//
// Copyright 2026 Nexterday (https://github.com/nexterday)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version. It comes without any warranty.
// See the LICENSE file for details.

declare(strict_types=1);

namespace PluginProof\Finding;

use PluginProof\Analysis;

/**
 * Names for findings that stay the same when lines move.
 */
final class Fingerprints
{
    /**
     * @param Finding[] $findings
     * @return array<string, Finding> Findings by fingerprint.
     */
    public static function of(Analysis $analysis, array $findings): array
    {
        $result = [];
        foreach ($findings as $finding) {
            $lines = explode("\n", $analysis->plugin->read($finding->file));
            $code = preg_replace('/\s+/', '', $lines[$finding->line - 1] ?? '');
            $parts = [$finding->rule, $finding->file, self::place($analysis, $finding), $code, $finding->subject];
            $base = implode("\0", $parts);
            // The same fault twice in the same function, on two equal lines.
            for ($number = 1; $number === 1 || isset($result[$print]); $number++) {
                $print = substr(hash('sha256', "$base\0$number"), 0, 20);
            }
            $result[$print] = $finding;
        }
        return $result;
    }

    private static function place(Analysis $analysis, Finding $finding): string
    {
        $best = null;
        foreach ($analysis->code->units as $unit) {
            $isInside = $unit->node !== null && $unit->file->path === $finding->file
                && $unit->node->getStartLine() <= $finding->line && $unit->node->getEndLine() >= $finding->line;
            if ($isInside && ($best?->node === null || $unit->line() > $best->line())) {
                $best = $unit;
            }
        }
        return $best === null ? '' : $best->id;
    }
}
