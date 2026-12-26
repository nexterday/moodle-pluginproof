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

namespace PluginProof\Proof;

use PluginProof\Finding\Finding;
use PluginProof\Flow\Step;
use PluginProof\Plugin\Plugin;

/**
 * Report of a run on the throwaway site.
 */
final class ProofResult
{
    /** @var Finding[] */
    public readonly array $findings;

    public function __construct(private readonly Plugin $plugin, private readonly LeakTest $test)
    {
        $findings = $test->findings;
        usort($findings, static fn(Finding $a, Finding $b): int => [$b->rank(), $a->level, $a->subject]
            <=> [$a->rank(), $b->level, $b->subject]);
        $this->findings = $findings;
    }

    public function exceeds(string $limit): bool
    {
        $rank = (int) array_search($limit, Finding::SEVERITIES, true);
        foreach ($this->findings as $finding) {
            if ($finding->rank() >= $rank) {
                return true;
            }
        }
        return false;
    }

    public function text(): string
    {
        $text = "{$this->plugin->component} {$this->plugin->release}\n";
        foreach ($this->findings as $finding) {
            $text .= "\n" . strtoupper($finding->severity) . "  $finding->file:$finding->line  [$finding->rule, "
                . "$finding->level]\n  $finding->message.\n";
            foreach ($finding->steps as $step) {
                $text .= "    $step->text\n";
            }
            $text .= "  $finding->advice\n";
        }
        $text .= "\n{$this->test->requests} requests\n";
        if ($this->test->gaps !== []) {
            $text .= "Not checked:\n  " . implode("\n  ", $this->test->gaps) . "\n";
        }
        $count = count($this->findings);
        $text .= "\n" . ($count === 1 ? '1 finding' : "$count findings") . "\n";
        return (string) preg_replace('/[\x00-\x08\x0B-\x1F\x7F]/', '', $text);
    }

    public function json(): string
    {
        $list = array_map(static fn(Finding $f): array => [
            'rule' => $f->rule, 'severity' => $f->severity, 'level' => $f->level, 'file' => $f->file, 'line' => $f->line,
            'message' => $f->message, 'steps' => array_map(static fn(Step $s): string => $s->text, $f->steps),
        ], $this->findings);
        return json_encode(
            ['format' => 1, 'component' => $this->plugin->component, 'requests' => $this->test->requests,
                'findings' => $list, 'notChecked' => $this->test->gaps],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE
        ) . "\n";
    }
}
