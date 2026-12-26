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
use PluginProof\Plugin\Plugin;

/**
 * Prints findings for the terminal.
 */
final class FindingsText
{
    /**
     * @param Finding[] $findings
     * @param string[] $gaps What was not checked.
     */
    public static function render(Plugin $plugin, array $findings, array $gaps = []): string
    {
        $text = "$plugin->component $plugin->release\n";
        foreach ($findings as $finding) {
            $text .= "\n" . strtoupper($finding->severity) . "  $finding->file:$finding->line  [$finding->rule, "
                . "$finding->level]\n  $finding->message.\n";
            foreach ($finding->steps as $step) {
                $place = $step->line > 0 ? "$step->file:$step->line" : $step->file;
                $text .= "    $step->text" . ($place === '' ? '' : " ($place)") . "\n";
            }
            $text .= $finding->advice === '' ? '' : "  $finding->advice\n";
        }
        if ($gaps !== []) {
            $text .= "\nNot checked:\n  " . implode("\n  ", $gaps) . "\n";
        }
        return $text . "\n" . (count($findings) === 1 ? '1 finding' : count($findings) . ' findings') . "\n";
    }
}
