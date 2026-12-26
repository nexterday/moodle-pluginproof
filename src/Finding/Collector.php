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

namespace PluginProof\Finding;

/**
 * Collects findings and keeps each one once.
 */
final class Collector
{
    /** @var array<string, Finding> */
    private array $findings = [];

    private bool $active = true;

    /**
     * Switches collecting off while the code is only read to learn something.
     */
    public function active(bool $active): void
    {
        $this->active = $active;
    }

    public function isActive(): bool
    {
        return $this->active;
    }

    public function add(Finding $finding): void
    {
        if (!$this->active) {
            return;
        }
        $key = implode('|', [$finding->rule, $finding->file, $finding->line, $finding->subject]);
        $known = $this->findings[$key] ?? null;
        $better = $known === null || $finding->rank() > $known->rank()
            || ($known->level === Finding::SUSPECTED && $finding->level !== Finding::SUSPECTED);
        if ($better) {
            $this->findings[$key] = $finding;
        }
    }

    /**
     * @return Finding[] Worst first.
     */
    public function all(): array
    {
        $list = array_values($this->findings);
        usort($list, static fn(Finding $a, Finding $b): int => [$b->rank(), $a->file, $a->line, $a->rule, $a->subject]
            <=> [$a->rank(), $b->file, $b->line, $b->rule, $b->subject]);
        return $list;
    }
}
