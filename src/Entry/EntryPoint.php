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

namespace PluginProof\Entry;

use PluginProof\Code\Unit;

/**
 * A place where code of the plugin is started from outside.
 */
final class EntryPoint
{
    /**
     * @param Unit[] $units Code that runs, in order.
     * @param array<string, mixed> $declaration Entry of the db file, if there is one.
     */
    public function __construct(
        public readonly Kind $kind,
        public readonly string $name,
        public readonly array $units,
        public readonly array $declaration = [],
    ) {
    }

    public function file(): string
    {
        return $this->units[0]->file->path;
    }

    public function line(): int
    {
        return $this->units[0]->line();
    }
}
