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
 * A Moodle plugin on disk and the files that belong to it.
 */
final class Plugin
{
    /** Directories that never hold code served by the plugin. */
    private const SKIPPED = ['.git', '.github', 'node_modules', 'vendor', 'build', 'dist', 'dev'];

    /** @var array<string, string[]> Files by extension, relative to the root. */
    private array $files = [];

    /** @var array<string, string> Skipped files and the reason. */
    private array $skipped = [];

    /**
     * @param string $root Absolute directory of the plugin.
     * @param string $component Full name, such as mod_forum.
     * @param string $version Value of $plugin->version.
     * @param string $release Value of $plugin->release.
     * @param string[] $nested Absolute directories of plugins inside of this one.
     * @param Library[] $libraries Entries of thirdpartylibs.xml.
     */
    public function __construct(
        public readonly string $root,
        public readonly string $component,
        public readonly string $version,
        public readonly string $release,
        private readonly array $nested = [],
        public readonly array $libraries = [],
    ) {
        $this->collect();
    }

    public function type(): string
    {
        return explode('_', $this->component, 2)[0];
    }

    public function name(): string
    {
        return explode('_', $this->component, 2)[1] ?? '';
    }

    /**
     * Prefixes under which Moodle looks for the functions of this plugin in lib.php.
     *
     * @return string[]
     */
    public function functionPrefixes(): array
    {
        return $this->type() === 'mod' ? [$this->component, $this->name()] : [$this->component];
    }

    /**
     * @return string[] Relative paths, sorted.
     */
    public function files(string $extension): array
    {
        return $this->files[$extension] ?? [];
    }

    /**
     * @return array<string, string>
     */
    public function skipped(): array
    {
        return $this->skipped;
    }

    public function has(string $relative): bool
    {
        return $this->path($relative) !== null;
    }

    public function read(string $relative): string
    {
        $path = $this->path($relative);
        $content = $path !== null ? file_get_contents($path) : false;
        return $content === false ? '' : $content;
    }

    /**
     * Place of a file, or null when there is none or when it lies outside of the plugin.
     *
     * The code may come from a stranger, and a symbolic link must not bring other files of the computer into the report.
     */
    public function path(string $relative): ?string
    {
        $path = realpath($this->root . '/' . $relative);
        $root = rtrim((string) realpath($this->root), '/') . '/';
        return $path !== false && is_file($path) && str_starts_with($path, $root) ? $path : null;
    }

    private function collect(): void
    {
        $filter = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS),
            fn(\SplFileInfo $item): bool => $this->accept($item)
        );
        foreach (new \RecursiveIteratorIterator($filter) as $item) {
            if (!$item->isFile() || $item->isLink()) {
                continue;
            }
            $relative = $this->relative($item->getPathname());
            $this->files[strtolower($item->getExtension())][] = $relative;
        }
        foreach ($this->files as &$list) {
            sort($list);
        }
    }

    private function accept(\SplFileInfo $item): bool
    {
        $relative = $this->relative($item->getPathname());
        if ($item->isLink()) {
            $this->skipped[$relative] = 'symbolic link';
            return false;
        }
        if ($item->isDir()) {
            if (in_array($item->getFilename(), self::SKIPPED, true)) {
                if ($item->getFilename() !== '.git' && $item->getFilename() !== '.github') {
                    $this->skipped[$relative] = 'build or dependency directory';
                }
                return false;
            }
            if ($relative === 'tests') {
                return false;
            }
            if (in_array($item->getPathname(), $this->nested, true)) {
                $this->skipped[$relative] = 'plugin of its own';
                return false;
            }
        }
        foreach ($this->libraries as $library) {
            if ($relative === $library->location || str_starts_with($relative, $library->location . '/')) {
                $this->skipped[$library->location] = 'third party library';
                return false;
            }
        }
        return true;
    }

    private function relative(string $path): string
    {
        return ltrim(str_replace('\\', '/', substr($path, strlen($this->root))), '/');
    }
}
