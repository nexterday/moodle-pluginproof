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

use PluginProof\Analysis;
use PluginProof\Entry\AccessRow;

/**
 * Prints the entry point table for the terminal.
 */
final class TableText
{
    private const SHORT = [
        AccessRow::PRESENT => 'yes',
        AccessRow::PARTLY => 'partly',
        AccessRow::CORE => 'Moodle',
        AccessRow::MISSING => 'NO',
        AccessRow::NOT_NEEDED => '-',
    ];

    public static function render(Analysis $analysis): string
    {
        $plugin = $analysis->plugin;
        $rows = [['Kind', 'Entry point', 'Login', 'Capability', 'Sesskey', 'Groups', 'Changes']];
        foreach ($analysis->table as $row) {
            $capabilities = $row->capabilities();
            $state = self::SHORT[$row->capability()];
            $rows[] = [
                $row->entry->kind->value,
                self::cut($row->entry->name, 60),
                self::SHORT[$row->login()],
                $capabilities === [] ? $state : $state . ': ' . self::cut(implode(', ', $capabilities), 48),
                self::SHORT[$row->sesskey()],
                $row->groups() === AccessRow::PRESENT ? 'yes' : '-',
                self::cut(implode(', ', $row->writes()), 40),
            ];
        }
        $text = "$plugin->component $plugin->release\n\n" . self::columns($rows);
        foreach ($analysis->code->errors as $path => $message) {
            $text .= "\nNot read: $path ($message)";
        }
        foreach ($analysis->unresolved as $name) {
            $text .= "\nDeclared, but no code found: $name";
        }
        return rtrim($text) . "\n";
    }

    /**
     * @param array<int, string[]> $rows
     */
    private static function columns(array $rows): string
    {
        $widths = [];
        foreach ($rows as $row) {
            foreach ($row as $column => $value) {
                $widths[$column] = max($widths[$column] ?? 0, mb_strlen($value));
            }
        }
        $text = '';
        foreach ($rows as $number => $row) {
            $line = '';
            foreach ($row as $column => $value) {
                $line .= $value . str_repeat(' ', $widths[$column] - mb_strlen($value) + 2);
            }
            $text .= rtrim($line) . "\n";
            if ($number === 0) {
                $text .= str_repeat('-', array_sum($widths) + 2 * (count($widths) - 1)) . "\n";
            }
        }
        return $text;
    }

    private static function cut(string $text, int $length): string
    {
        return mb_strlen($text) > $length ? mb_substr($text, 0, $length - 3) . '...' : $text;
    }
}
