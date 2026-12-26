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

/**
 * Findings that were there before and are not reported again.
 */
final class Baseline
{
    private const FORMAT = 1;

    /**
     * @param array<string, array<string, true>> $known Fingerprints by component.
     */
    private function __construct(private readonly array $known)
    {
    }

    public static function none(): self
    {
        return new self([]);
    }

    public static function load(string $path): self
    {
        $content = is_file($path) ? json_decode((string) file_get_contents($path), true) : null;
        if (!is_array($content) || ($content['format'] ?? null) !== self::FORMAT || !is_array($content['plugins'] ?? null)) {
            throw new \InvalidArgumentException("$path is not a baseline of PluginProof");
        }
        $known = [];
        foreach ($content['plugins'] as $component => $findings) {
            $known[(string) $component] = array_fill_keys(array_keys(is_array($findings) ? $findings : []), true);
        }
        return new self($known);
    }

    public function has(string $component, string $fingerprint): bool
    {
        return isset($this->known[$component][$fingerprint]);
    }

    /**
     * Fingerprints that are in the baseline and were not found any more.
     *
     * @param array<string, Finding> $found
     */
    public function solved(string $component, array $found): int
    {
        return count(array_diff_key($this->known[$component] ?? [], $found));
    }

    /**
     * @param array<string, array<string, Finding>> $plugins Findings by component and fingerprint.
     */
    public static function write(array $plugins): string
    {
        $content = [];
        foreach ($plugins as $component => $findings) {
            $content[$component] = array_map(
                static fn(Finding $finding): string => "$finding->rule $finding->file: $finding->message",
                $findings
            );
            ksort($content[$component]);
        }
        return json_encode(
            ['format' => self::FORMAT, 'plugins' => $content],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE
        ) . "\n";
    }
}
