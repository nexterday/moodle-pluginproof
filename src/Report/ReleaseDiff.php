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

use PhpParser\Node;
use PhpParser\NodeFinder;
use PluginProof\Code\Literal;
use PluginProof\Entry\AccessRow;
use PluginProof\Finding\Baseline;
use PluginProof\Finding\Result;
use PluginProof\Finding\Settings;
use PluginProof\Flow\Schema;
use PluginProof\Scan;

/**
 * What changed between two releases for the people who decide about an update.
 */
final class ReleaseDiff
{
    public static function render(Scan $old, Scan $new): string
    {
        $text = "# {$new->plugin->component}: {$old->plugin->release} to {$new->plugin->release}\n";
        $text .= self::section('Entry points', self::entries($old), self::entries($new));
        $text .= self::section('Capabilities', self::capabilities($old), self::capabilities($new));
        $text .= self::section('Fields with personal data', self::personal($old), self::personal($new));
        $text .= self::section('Outside addresses in the code', self::hosts($old), self::hosts($new));
        $before = (new Result($old, Baseline::none(), Settings::none()))->all;
        $after = (new Result($new, Baseline::none(), Settings::none()))->all;
        $names = static fn(array $list): array => array_map(
            static fn($finding): string => "$finding->severity, $finding->rule: $finding->message",
            $list
        );
        return $text . self::section('Findings', $names($before), $names($after));
    }

    /**
     * @param array<string, string> $old
     * @param array<string, string> $new
     */
    private static function section(string $title, array $old, array $new): string
    {
        $text = '';
        foreach (array_diff_key($new, $old) as $key => $value) {
            $text .= '- New: ' . ($title === 'Findings' ? $value : trim("$key $value")) . "\n";
        }
        foreach (array_diff_key($old, $new) as $key => $value) {
            $text .= '- Removed: ' . ($title === 'Findings' ? $value : $key) . "\n";
        }
        foreach (array_intersect_key($new, $old) as $key => $value) {
            if ($value !== $old[$key] && $title !== 'Findings') {
                $text .= "- Changed: $key\n  - before: $old[$key]\n  - now: $value\n";
            }
        }
        return "\n## $title\n\n" . ($text === '' ? "No changes.\n" : $text);
    }

    /**
     * @return array<string, string>
     */
    private static function entries(Scan $scan): array
    {
        $result = [];
        foreach ($scan->analysis->table as $row) {
            $capabilities = implode(', ', array_unique($row->capabilities()));
            $result["{$row->entry->kind->value} {$row->entry->name}"] = 'login ' . $row->login() . ', capability '
                . ($capabilities === '' ? $row->capability() : $capabilities)
                . ($row->sesskey() === AccessRow::MISSING ? ', no session key' : '');
        }
        return $result;
    }

    /**
     * @return array<string, string>
     */
    private static function capabilities(Scan $scan): array
    {
        $file = $scan->analysis->code->files['db/access.php'] ?? null;
        $result = [];
        foreach ($file === null ? [] : Literal::assigned($file->statements, 'capabilities') as $name => $about) {
            $about = is_array($about) ? $about : [];
            $roles = is_array($about['archetypes'] ?? null) ? array_keys($about['archetypes']) : [];
            $result[(string) $name] = 'for ' . ($roles === [] ? 'nobody by default' : implode(', ', $roles));
        }
        return $result;
    }

    /**
     * @return array<string, string>
     */
    private static function personal(Scan $scan): array
    {
        $result = [];
        foreach ((new Schema($scan->plugin))->tables() as $table => $fields) {
            foreach (array_keys($fields) as $field) {
                if (preg_match('/user|student|email|firstname|lastname|author|grader|ipaddress|^ip$/', $field)) {
                    $result["$table.$field"] = '';
                }
            }
        }
        return $result;
    }

    /**
     * @return array<string, string>
     */
    private static function hosts(Scan $scan): array
    {
        $result = [];
        $finder = new NodeFinder();
        $isText = static fn(Node $n): bool => $n instanceof Node\Scalar\String_;
        foreach ($scan->analysis->code->files as $file) {
            foreach ($finder->find($file->statements, $isText) as $node) {
                $isAddress = $node instanceof Node\Scalar\String_
                    && preg_match('~^https?://([a-z0-9.-]+\.[a-z]{2,})~i', $node->value, $match);
                if ($isAddress) {
                    $result[strtolower($match[1])] = '';
                }
            }
        }
        return $result;
    }
}
