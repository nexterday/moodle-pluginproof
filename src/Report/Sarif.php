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

use PluginProof\Cli\Application;
use PluginProof\Finding\Finding;
use PluginProof\Finding\Result;
use PluginProof\Rule\Catalogue;

/**
 * The format that GitHub shows under "Code scanning".
 */
final class Sarif
{
    /** Numbers as used by GitHub, where 7.0 and more is high. */
    private const SEVERITY = [
        Finding::HIGH => ['error', '8.0'],
        Finding::MEDIUM => ['warning', '5.5'],
        Finding::LOW => ['note', '3.0'],
        Finding::NOTE => ['note', '1.0'],
    ];

    /**
     * @param Result[] $results
     * @param string $root Directory that paths start from, usually that of the repository.
     */
    public static function render(array $results, string $root): string
    {
        $list = [];
        $rules = [];
        foreach ($results as $result) {
            $base = self::relative($result->plugin->root, $root);
            foreach ($result->open as $print => $finding) {
                $rules[$finding->rule] = max($rules[$finding->rule] ?? '0', self::SEVERITY[$finding->severity][1]);
                $entry = [
                    'ruleId' => $finding->rule,
                    'level' => self::SEVERITY[$finding->severity][0],
                    'message' => ['text' => trim("$finding->message ($finding->level). $finding->advice")],
                    'locations' => [self::location($base . $finding->file, $finding->line)],
                    'partialFingerprints' => ['pluginproof/v1' => $print],
                ];
                $steps = [];
                foreach ($finding->steps as $step) {
                    if ($step->file !== '' && $step->line > 0) {
                        $steps[] = ['location' => self::location($base . $step->file, $step->line, $step->text)];
                    }
                }
                if ($steps !== []) {
                    $entry['codeFlows'] = [['threadFlows' => [['locations' => $steps]]]];
                }
                $list[] = $entry;
            }
        }
        ksort($rules);
        $about = [];
        foreach ($rules as $rule => $number) {
            $about[] = [
                'id' => $rule,
                'shortDescription' => ['text' => Catalogue::title($rule)],
                'properties' => ['security-severity' => $number, 'tags' => ['security']],
            ];
        }
        return json_encode([
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => ['driver' => [
                    'name' => 'PluginProof',
                    'version' => Application::VERSION,
                    'informationUri' => 'https://github.com/nexterday/moodle-pluginproof',
                    'rules' => $about,
                ]],
                'results' => $list,
            ]],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    }

    public static function relative(string $path, string $root): string
    {
        $path = realpath($path) ?: $path;
        $root = rtrim(realpath($root) ?: $root, '/') . '/';
        if ($path . '/' === $root) {
            return '';
        }
        return str_starts_with($path, $root) ? substr($path, strlen($root)) . '/' : '';
    }

    /**
     * @return array<string, mixed>
     */
    private static function location(string $path, int $line, string $text = ''): array
    {
        $location = ['physicalLocation' => [
            'artifactLocation' => ['uri' => str_replace('%2F', '/', rawurlencode($path))],
            'region' => ['startLine' => max(1, $line)],
        ]];
        return $text === '' ? $location : $location + ['message' => ['text' => $text]];
    }
}
