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
 * A check or an effect found in the code that an entry point reaches.
 */
final class Guard
{
    public const LOGIN = 'login';
    public const CAPABILITY = 'capability';
    public const SESSKEY = 'sesskey';
    public const CONTEXT = 'context';
    public const GROUPS = 'groups';
    public const TOKEN = 'token';
    public const VISIBLE = 'visible';
    public const WRITE = 'write';
    public const READ = 'read';
    public const OUTPUT = 'output';

    /**
     * @param string $type One of the constants.
     * @param string $detail Capability, table or function.
     * @param bool $enforced The code stops when the check fails. False for checks whose result the code uses itself.
     * @param Unit $unit Where it was found.
     * @param string[] $path Labels of the units from the entry point to this one.
     */
    public function __construct(
        public readonly string $type,
        public readonly string $detail,
        public readonly bool $enforced,
        public readonly Unit $unit,
        public readonly int $line,
        public readonly array $path = [],
    ) {
    }

    public function place(): string
    {
        return $this->unit->file->path . ':' . $this->line;
    }
}
