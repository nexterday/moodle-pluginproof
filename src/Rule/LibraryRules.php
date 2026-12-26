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

namespace PluginProof\Rule;

use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Plugin\Plugin;

/**
 * Libraries that a plugin brings along: whether they are named, and whether faults of their version are known.
 */
final class LibraryRules
{
    private const SERVICE = 'https://api.osv.dev/v1/query';

    /** @var string[] */
    public array $gaps = [];

    /**
     * @param (callable(string, string, string): ?array<mixed>)|null $ask Gets registry, name and version and returns the
     *     answer of the service, or null when there is none. Without it nothing is sent.
     */
    public function __construct(
        private readonly Plugin $plugin,
        private readonly Collector $findings,
        private readonly mixed $ask = null
    ) {
    }

    public function run(): void
    {
        $unknown = [];
        $waiting = [];
        foreach ($this->packages() as [$registry, $name, $version, $label, $path, $line]) {
            if ($registry === '' || $version === '') {
                $unknown[] = $label;
            } elseif ($this->ask === null) {
                $waiting[] = $label;
            } else {
                $answer = ($this->ask)($registry, $name, $version);
                if ($answer === null) {
                    $waiting[] = $label;
                    continue;
                }
                $this->report($answer, $label, $path, $line);
            }
        }
        if ($unknown !== []) {
            $this->gaps[] = 'Libraries without a known package name or version: ' . implode(', ', $unknown);
        }
        if ($waiting !== []) {
            $this->gaps[] = ($this->ask === null ? 'Known faults of libraries, use --online to ask osv.dev: '
                : 'Known faults of libraries, osv.dev gave no answer: ') . implode(', ', $waiting);
        }
    }

    /**
     * Asks osv.dev. Only registry, name and version of the library leave the computer.
     *
     * @return array<mixed>|null
     */
    public static function osv(string $registry, string $name, string $version): ?array
    {
        $body = json_encode(['version' => $version, 'package' => ['name' => $name, 'ecosystem' => $registry]]);
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/json\r\nUser-Agent: PluginProof\r\n",
            'content' => $body,
            'timeout' => 10,
            'follow_location' => 0,
        ]]);
        $answer = @file_get_contents(self::SERVICE, false, $context, 0, 4_000_000);
        $data = $answer === false ? null : json_decode($answer, true);
        return is_array($data) ? $data : null;
    }

    /**
     * @param array<mixed> $answer
     */
    private function report(array $answer, string $label, string $path, int $line): void
    {
        $names = [];
        foreach (is_array($answer['vulns'] ?? null) ? $answer['vulns'] : [] as $fault) {
            if (!is_array($fault) || isset($fault['withdrawn'])) {
                continue;
            }
            $aliases = array_filter(is_array($fault['aliases'] ?? null) ? $fault['aliases'] : [], is_string(...));
            $cve = array_values(array_filter($aliases, static fn(string $a): bool => str_starts_with($a, 'CVE-')));
            $id = is_string($fault['id'] ?? null) ? $fault['id'] : '?';
            $names[$cve[0] ?? $id] = true;
        }
        if ($names !== []) {
            ksort($names);
            $this->findings->add(new Finding(
                'library-fault',
                Finding::MEDIUM,
                Finding::TRACED,
                $path,
                $line,
                "The library $label has known faults: " . implode(', ', array_keys($names)),
                $label,
                [],
                'Update the library, or find out whether the plugin uses the faulty part.'
            ));
        }
    }

    /**
     * @return list<array{string, string, string, string, string, int}> Registry, name, version, label, file and line.
     */
    private function packages(): array
    {
        $file = dirname(__DIR__, 2) . '/data/libraries.json';
        $known = json_decode((string) file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
        $list = [];
        foreach ($this->plugin->libraries as $library) {
            $key = strtolower((string) preg_replace('/(\.min)?(\.js)?$/i', '', trim($library->name)));
            [$registry, $name] = $known[$key] ?? ['', ''];
            $version = ltrim($library->version, 'vV');
            $version = preg_match('/^\d[\w.+-]*$/', $version) ? $version : '';
            $label = trim("$library->name $library->version");
            $list[] = [$registry, $name, $version, $label, 'thirdpartylibs.xml',
                $this->line('thirdpartylibs.xml', $library->location)];
        }
        $lock = $this->plugin->has('composer.lock') ? json_decode($this->plugin->read('composer.lock'), true) : null;
        foreach (is_array($lock['packages'] ?? null) ? $lock['packages'] : [] as $package) {
            $name = is_array($package) && is_string($package['name'] ?? null) ? $package['name'] : '';
            $version = is_array($package) && is_string($package['version'] ?? null) ? ltrim($package['version'], 'v') : '';
            if ($name !== '' && $version !== '') {
                $list[] = ['Packagist', $name, $version, "$name $version", 'composer.lock',
                    $this->line('composer.lock', "\"$name\"")];
            }
        }
        return $list;
    }

    private function line(string $path, string $text): int
    {
        foreach (explode("\n", $this->plugin->read($path)) as $number => $line) {
            if ($text !== '' && str_contains($line, $text)) {
                return $number + 1;
            }
        }
        return 1;
    }
}
