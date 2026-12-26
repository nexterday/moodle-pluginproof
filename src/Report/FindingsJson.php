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

namespace PluginProof\Report;

use PluginProof\Finding\Finding;
use PluginProof\Finding\Result;
use PluginProof\Flow\Step;

/**
 * Findings for other programs.
 */
final class FindingsJson
{
    /**
     * @param Result[] $results
     */
    public static function render(array $results): string
    {
        $plugins = [];
        foreach ($results as $result) {
            $suppressed = [];
            foreach ($result->suppressed as $print => [$finding, $reason]) {
                $suppressed[] = self::finding($print, $finding) + ['reason' => $reason];
            }
            $open = [];
            foreach ($result->open as $print => $finding) {
                $open[] = self::finding($print, $finding);
            }
            $plugins[] = [
                'component' => $result->plugin->component,
                'release' => $result->plugin->release,
                'findings' => $open,
                'suppressed' => $suppressed,
                'inBaseline' => $result->inBaseline,
                'checked' => $result->coverage,
                'notChecked' => $result->gaps,
            ];
        }
        return json_encode(
            ['format' => 1, 'plugins' => $plugins],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE
        ) . "\n";
    }

    /**
     * @return array<string, mixed>
     */
    private static function finding(string $print, Finding $finding): array
    {
        return [
            'fingerprint' => $print,
            'rule' => $finding->rule,
            'severity' => $finding->severity,
            'level' => $finding->level,
            'file' => $finding->file,
            'line' => $finding->line,
            'message' => $finding->message,
            'advice' => $finding->advice,
            'steps' => array_map(static fn(Step $step): array => [
                'text' => $step->text,
                'file' => $step->file,
                'line' => $step->line,
            ], $finding->steps),
        ];
    }
}
