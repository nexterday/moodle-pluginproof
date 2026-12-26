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

namespace PluginProof\Flow;

use PluginProof\Code\Unit;

/**
 * One running call: its variables and what it has returned so far.
 */
final class Frame
{
    /** @var Value[] */
    public array $returned = [];

    /** Whether echo writes HTML. False for downloads and commands. */
    public bool $html = true;

    /**
     * @param Value $variables Holds the variables as fields.
     */
    public function __construct(
        public readonly Unit $unit,
        public readonly Value $variables,
        public readonly int $depth,
    ) {
    }

    public function file(): string
    {
        return $this->unit->file->path;
    }
}
