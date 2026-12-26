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

namespace PluginProof\Core;

/**
 * What is known about one Moodle version.
 */
final class Knowledge
{
    private const DATA = __DIR__ . '/../../data/core';

    /** @var array<string, self> */
    private static array $loaded = [];

    /** @var array<string, true> */
    public readonly array $functions;

    /** @var array<string, true> */
    public readonly array $classes;

    /** @var array<string, true> */
    public readonly array $capabilities;

    /** @var array<string, array{since: string, replacement: string}> */
    public readonly array $deprecated;

    /** @var array<string, string> */
    public readonly array $renamed;

    /** @var array<string, array<string, string>> */
    public readonly array $templates;

    /** @var array<string, array{parent: string, methods: array<string, string[]>}> */
    public readonly array $renderers;

    public readonly int $branch;

    private function __construct(public readonly string $version)
    {
        $directory = self::DATA . '/' . $version;
        $this->functions = self::names("$directory/functions.txt");
        $this->classes = self::names("$directory/classes.txt");
        $this->capabilities = self::names("$directory/capabilities.txt");
        $this->deprecated = self::json("$directory/deprecated.json");
        $this->renamed = self::json("$directory/renamed.json");
        $this->templates = self::json("$directory/templates.json");
        $this->renderers = self::json("$directory/renderers.json");
        $this->branch = (int) (self::json("$directory/about.json")['branch'] ?? 0);
    }

    /**
     * @return self[] By version, the oldest first.
     */
    public static function all(): array
    {
        // glob() finds nothing inside of a phar.
        $versions = array_values(array_filter(
            scandir(self::DATA) ?: [],
            static fn(string $name): bool => preg_match('/^\d+\.\d+$/', $name) === 1
        ));
        usort($versions, static fn(string $a, string $b): int => version_compare($a, $b));
        return array_map(static fn(string $v): self => self::$loaded[$v] ??= new self($v), $versions);
    }

    /**
     * @return array<string, true>
     */
    private static function names(string $path): array
    {
        $names = is_file($path) ? file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
        return array_fill_keys($names ?: [], true);
    }

    /**
     * @return array<string, mixed>
     */
    private static function json(string $path): array
    {
        $content = is_file($path) ? json_decode((string) file_get_contents($path), true) : [];
        return is_array($content) ? $content : [];
    }
}
