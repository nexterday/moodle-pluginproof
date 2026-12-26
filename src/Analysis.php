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

namespace PluginProof;

use PluginProof\Code\CallResolver;
use PluginProof\Code\CodeBase;
use PluginProof\Entry\AccessRow;
use PluginProof\Entry\EntryPoint;
use PluginProof\Entry\EntryPointFinder;
use PluginProof\Entry\GuardFinder;
use PluginProof\Plugin\Plugin;

/**
 * Everything known about one plugin after reading its code.
 */
final class Analysis
{
    public readonly CodeBase $code;
    public readonly CallResolver $calls;
    public readonly GuardFinder $guards;

    /** @var EntryPoint[] */
    public readonly array $entries;

    /** @var AccessRow[] */
    public readonly array $table;

    /** @var string[] Declared entry points without code. */
    public readonly array $unresolved;

    public function __construct(public readonly Plugin $plugin)
    {
        $this->code = new CodeBase($plugin);
        $this->calls = new CallResolver($this->code);
        $this->guards = new GuardFinder($this->code, $this->calls);
        $finder = new EntryPointFinder($this->code, $this->calls);
        $this->entries = $finder->all();
        $this->unresolved = $finder->unresolved();
        $this->table = array_map(
            fn(EntryPoint $entry): AccessRow => new AccessRow($entry, $this->guards->forEntryPoint($entry)),
            $this->entries
        );
    }
}
