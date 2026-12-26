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

use PluginProof\Finding\Result;

/**
 * Prints findings for the terminal.
 */
final class FindingsText
{
    public static function render(Result $result): string
    {
        $plugin = $result->plugin;
        $text = "$plugin->component $plugin->release\n";
        foreach ($result->open as $finding) {
            $text .= "\n" . strtoupper($finding->severity) . "  $finding->file:$finding->line  [$finding->rule, "
                . "$finding->level]\n  $finding->message.\n";
            foreach ($finding->steps as $step) {
                $place = $step->line > 0 ? "$step->file:$step->line" : $step->file;
                $text .= "    $step->text" . ($place === '' ? '' : " ($place)") . "\n";
            }
            $text .= $finding->advice === '' ? '' : "  $finding->advice\n";
        }
        $checked = [];
        foreach ($result->coverage as $what => $number) {
            $checked[] = "$number $what";
        }
        $text .= "\nChecked: " . implode(', ', $checked) . "\n";
        if ($result->gaps !== []) {
            $text .= "Not checked:\n  " . implode("\n  ", $result->gaps) . "\n";
        }
        if ($result->suppressed !== []) {
            $text .= "Suppressed:\n";
            foreach ($result->suppressed as [$finding, $reason]) {
                $text .= "  $finding->rule in $finding->file:$finding->line: $reason\n";
            }
        }
        $count = count($result->open);
        $text .= "\n" . ($count === 1 ? '1 finding' : "$count findings");
        $text .= $result->inBaseline > 0 ? ", $result->inBaseline more in the baseline" : '';
        $text .= $result->solved > 0 ? ", $result->solved of the baseline are gone" : '';
        $text .= $result->suppressed !== [] ? ', ' . count($result->suppressed) . ' suppressed' : '';
        // Names of files and texts come from the plugin. They must not control the terminal.
        return preg_replace('/[\x00-\x08\x0B-\x1F\x7F]/', '', $text) . "\n";
    }
}
