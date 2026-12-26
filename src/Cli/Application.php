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

namespace PluginProof\Cli;

use PluginProof\Analysis;
use PluginProof\Core\Builder;
use PluginProof\Plugin\Plugin;
use PluginProof\Plugin\PluginFinder;
use PluginProof\Report\FindingsText;
use PluginProof\Report\TableText;
use PluginProof\Scan;

/**
 * The command line program.
 */
final class Application
{
    public const VERSION = '0.1.0-dev';

    private const HELP = <<<'TEXT'
        PluginProof, a security scanner for Moodle plugins

        Usage:
          pluginproof scan <path>                         Look for faults
          pluginproof table <path> [--format=text|json]   List all entry points with their access checks
          pluginproof --version
          pluginproof --help

        <path> is the directory of a plugin, or a directory with several plugins.

        TEXT;

    /**
     * @param string[] $arguments Without the name of the program.
     * @return int 0 without findings, 1 with findings, 2 when the check itself failed.
     */
    public function run(array $arguments): int
    {
        try {
            $options = Options::parse($arguments);
            return match ($options->command) {
                'table' => $this->table($options),
                'scan' => $this->scan($options),
                'core-data' => $this->coreData($options),
                'version' => $this->write('PluginProof ' . self::VERSION . "\n"),
                'help' => $this->write(self::HELP),
                default => throw new \InvalidArgumentException("Unknown command: $options->command"),
            };
        } catch (\InvalidArgumentException $error) {
            fwrite(STDERR, $error->getMessage() . "\n");
            return 2;
        }
    }

    private function table(Options $options): int
    {
        $options->allow('format');
        $options->oneOf('format', ['text', 'json']);
        $json = [];
        foreach ($this->plugins($options->path()) as $plugin) {
            $analysis = new Analysis($plugin);
            if ($options->get('format', 'text') === 'json') {
                $json[] = [
                    'component' => $plugin->component,
                    'release' => $plugin->release,
                    'entries' => array_map(static fn($row): array => $row->toArray(), $analysis->table),
                    'unread' => $analysis->code->errors,
                    'unresolved' => $analysis->unresolved,
                ];
            } else {
                $this->write(TableText::render($analysis) . "\n");
            }
        }
        if ($options->get('format', 'text') === 'json') {
            $this->write(json_encode($json, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
                | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        }
        return 0;
    }

    /**
     * Reads Moodle itself. Only needed when a new version of Moodle is out.
     */
    private function coreData(Options $options): int
    {
        $options->allow();
        $version = (new Builder())->build($options->path(), dirname(__DIR__, 2) . '/data/core');
        return $this->write("Data for Moodle $version written\n");
    }

    private function scan(Options $options): int
    {
        $options->allow();
        $found = false;
        foreach ($this->plugins($options->path()) as $plugin) {
            $scan = new Scan($plugin);
            $this->write(FindingsText::render($plugin, $scan->findings, $scan->gaps) . "\n");
            $found = $found || $scan->findings !== [];
        }
        return $found ? 1 : 0;
    }

    /**
     * @return Plugin[]
     */
    private function plugins(string $path): array
    {
        $plugins = PluginFinder::find($path);
        return $plugins !== [] ? $plugins : throw new \InvalidArgumentException("No plugin found in $path");
    }

    private function write(string $text): int
    {
        fwrite(STDOUT, $text);
        return 0;
    }
}
