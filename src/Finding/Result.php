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

use PluginProof\Plugin\Plugin;
use PluginProof\Scan;

/**
 * Findings of one plugin, split into those to report and those that are known.
 */
final class Result
{
    /** @var array<string, Finding> Findings to report, by fingerprint. */
    public readonly array $open;

    /** @var array<string, array{Finding, string}> Accepted findings with the reason. */
    public readonly array $suppressed;

    public readonly int $inBaseline;
    public readonly int $solved;

    /** @var string[] */
    public readonly array $gaps;

    /** @var array<string, int> Numbers for the section on coverage. */
    public readonly array $coverage;

    public readonly Plugin $plugin;

    /** @var array<string, Finding> */
    public readonly array $all;

    public function __construct(public readonly Scan $scan, Baseline $baseline, Settings $settings, string $level = '')
    {
        $this->plugin = $scan->plugin;
        $this->all = Fingerprints::of($scan->analysis, $scan->findings);
        $open = [];
        $suppressed = [];
        $known = 0;
        foreach ($this->all as $print => $finding) {
            $reason = $settings->reason($finding);
            if ($reason !== null) {
                $suppressed[$print] = [$finding, $reason];
            } elseif ($baseline->has($this->plugin->component, $print)) {
                $known++;
            } elseif ($level === '' || $finding->level !== Finding::SUSPECTED) {
                $open[$print] = $finding;
            }
        }
        $this->open = $open;
        $this->suppressed = $suppressed;
        $this->inBaseline = $known;
        $this->solved = $baseline->solved($this->plugin->component, $this->all);
        $skipped = [];
        foreach ($this->plugin->skipped() as $path => $reason) {
            $skipped[] = "$path ($reason)";
        }
        $this->gaps = [...$scan->gaps, ...$skipped, ...$settings->notes];
        $this->coverage = [
            'PHP files' => count($this->plugin->files('php')),
            'templates' => count($this->plugin->files('mustache')),
            'scripts' => count(array_filter(
                $this->plugin->files('js'),
                static fn(string $path): bool => str_starts_with($path, 'amd/src/')
            )),
            'entry points' => count($scan->analysis->entries),
        ];
    }

    /**
     * Whether something at least as severe as the limit is open.
     */
    public function exceeds(string $limit): bool
    {
        $rank = (int) array_search($limit, Finding::SEVERITIES, true);
        foreach ($this->open as $finding) {
            if ($finding->rank() >= $rank) {
                return true;
            }
        }
        return false;
    }
}
