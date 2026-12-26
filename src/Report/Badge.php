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

/**
 * File for a badge of shields.io. It shows a number and the version of the rules, never a grade.
 */
final class Badge
{
    /**
     * @param Result[] $results
     */
    public static function render(array $results, string $version): string
    {
        $count = 0;
        foreach ($results as $result) {
            foreach ($result->open as $finding) {
                $count += $finding->severity === Finding::NOTE ? 0 : 1;
            }
        }
        return json_encode([
            'schemaVersion' => 1,
            'label' => "PluginProof $version",
            'message' => $count === 1 ? '1 open finding' : "$count open findings",
            'color' => $count === 0 ? 'blue' : 'orange',
        ], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . "\n";
    }

    /**
     * A pull request must not change what the badge says.
     */
    public static function isAllowed(): bool
    {
        return !in_array(getenv('GITHUB_EVENT_NAME'), ['pull_request', 'pull_request_target'], true);
    }
}
