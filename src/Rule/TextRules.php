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

use PluginProof\Analysis;
use PluginProof\Code\Literal;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;

/**
 * Texts that administrators and people need to judge rights and personal data.
 */
final class TextRules
{
    public function __construct(private readonly Analysis $analysis, private readonly Collector $findings)
    {
    }

    public function run(): void
    {
        $plugin = $this->analysis->plugin;
        $name = $plugin->type() === 'mod' ? $plugin->name() : $plugin->component;
        $source = $plugin->read("lang/en/$name.php");
        if ($source === '') {
            return;
        }
        preg_match_all('/\$string\[[\'"]([^\'"]+)[\'"]\]/', $source, $match);
        $known = array_fill_keys($match[1], true);
        $needed = [];
        foreach ($plugin->files('php') as $path) {
            if (str_starts_with($path, 'classes/privacy/')) {
                preg_match_all('/[\'"](privacy:[a-z0-9_:]*[a-z0-9_])[\'"]/', $plugin->read($path), $match);
                $needed += array_fill_keys($match[1], $path);
            }
        }
        $files = ['db/access.php' => ['capabilities', ''], 'db/messages.php' => ['messageproviders', 'messageprovider:'],
            'db/caches.php' => ['definitions', 'cachedef_']];
        foreach ($files as $path => [$variable, $prefix]) {
            $file = $this->analysis->code->files[$path] ?? null;
            foreach (array_keys($file === null ? [] : Literal::assigned($file->statements, $variable)) as $key) {
                $key = $path === 'db/access.php' ? substr((string) $key, (int) strpos((string) $key, '/') + 1) : $key;
                $needed[$prefix . $key] = $path;
            }
        }
        foreach ($needed as $key => $path) {
            if (!isset($known[$key])) {
                $this->findings->add(new Finding(
                    'missing-text',
                    Finding::NOTE,
                    Finding::TRACED,
                    $path,
                    1,
                    "The text \"$key\" is missing, so people see [[{$key}]] instead",
                    (string) $key,
                    [],
                    "Add it to lang/en/$name.php."
                ));
            }
        }
    }
}
