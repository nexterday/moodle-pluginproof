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
 * Annotations and a summary for GitHub Actions. They also work with the read-only token of a pull request from a fork.
 */
final class GitHub
{
    private const KIND = [Finding::HIGH => 'error', Finding::MEDIUM => 'warning', Finding::LOW => 'notice',
        Finding::NOTE => 'notice'];

    /**
     * @param Result[] $results
     */
    public static function annotations(array $results, string $root): string
    {
        $text = '';
        foreach ($results as $result) {
            $base = Sarif::relative($result->plugin->root, $root);
            foreach ($result->open as $finding) {
                $text .= '::' . self::KIND[$finding->severity] . ' file=' . self::property($base . $finding->file)
                    . ",line=$finding->line,title=" . self::property("$finding->rule ($finding->level)") . '::'
                    . self::message(trim("$finding->message. $finding->advice")) . "\n";
            }
        }
        return $text;
    }

    /**
     * @param Result[] $results
     */
    public static function summary(array $results): string
    {
        $text = "## PluginProof\n";
        foreach ($results as $result) {
            $text .= "\n### {$result->plugin->component} " . self::cell($result->plugin->release) . "\n\n";
            if ($result->open === []) {
                $text .= "No open findings. This does not mean that the plugin is secure.\n";
            } else {
                $text .= "| Severity | Level | Rule | Place | Finding |\n|---|---|---|---|---|\n";
            }
            foreach ($result->open as $finding) {
                $place = self::cell("$finding->file:$finding->line");
                $message = self::cell($finding->message);
                $text .= "| $finding->severity | $finding->level | $finding->rule | $place | $message |\n";
            }
            $text .= "\nIn the baseline: $result->inBaseline. Suppressed: " . count($result->suppressed) . ".\n";
            if ($result->gaps !== []) {
                $text .= "\n<details><summary>Not checked</summary>\n\n";
                foreach ($result->gaps as $gap) {
                    $text .= '- ' . self::cell($gap) . "\n";
                }
                $text .= "\n</details>\n";
            }
        }
        return $text;
    }

    private static function message(string $text): string
    {
        return str_replace(['%', "\r", "\n"], ['%25', '%0D', '%0A'], $text);
    }

    private static function property(string $text): string
    {
        return str_replace([':', ','], ['%3A', '%2C'], self::message($text));
    }

    /**
     * Names of files and texts come from the plugin, so they must not become Markdown or HTML of the summary.
     */
    private static function cell(string $text): string
    {
        $text = htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE);
        return (string) preg_replace('/([\\\\`*_\[\]|~@#!])/', '\\\\$1', str_replace(["\r", "\n"], ' ', $text));
    }
}
