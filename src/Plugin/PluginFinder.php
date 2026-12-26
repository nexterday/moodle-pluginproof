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

namespace PluginProof\Plugin;

/**
 * Finds plugins below a directory by their version.php.
 */
final class PluginFinder
{
    private const IGNORED = ['.git', 'node_modules', 'vendor', 'tests', 'build', 'dist'];

    /**
     * @return Plugin[]
     */
    public static function find(string $path): array
    {
        $root = realpath($path);
        if ($root === false || !is_dir($root)) {
            throw new \InvalidArgumentException("Directory not found: $path");
        }
        $found = [];
        $filter = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn(\SplFileInfo $item): bool => !$item->isLink()
                && !($item->isDir() && in_array($item->getFilename(), self::IGNORED, true))
        );
        foreach (new \RecursiveIteratorIterator($filter) as $item) {
            if ($item->getFilename() !== 'version.php') {
                continue;
            }
            $details = self::details((string) file_get_contents($item->getPathname()));
            if ($details['component'] !== '') {
                $found[dirname($item->getPathname())] = $details;
            }
        }
        ksort($found);
        $plugins = [];
        foreach ($found as $directory => $details) {
            $nested = array_filter(
                array_keys($found),
                static fn(string $other): bool => str_starts_with($other, $directory . '/')
            );
            $plugins[] = new Plugin(
                $directory,
                $details['component'],
                $details['version'],
                $details['release'],
                array_values($nested),
                Library::fromFile($directory . '/thirdpartylibs.xml'),
            );
        }
        return $plugins;
    }

    /**
     * Reads version.php as text. The file is never executed.
     *
     * @return array{component: string, version: string, release: string}
     */
    private static function details(string $code): array
    {
        $value = static function (string $name) use ($code): string {
            $pattern = '/\$(?:plugin|module)->' . $name . '\s*=\s*[\'"]?([^\'";]+)/';
            return preg_match($pattern, $code, $match) ? trim($match[1]) : '';
        };
        $component = $value('component');
        return [
            'component' => preg_match('/^[a-z]+_[a-z0-9_]+$/', $component) ? $component : '',
            'version' => $value('version'),
            'release' => $value('release'),
        ];
    }
}
