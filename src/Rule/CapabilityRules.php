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

use PhpParser\Node;
use PhpParser\Node\Expr;
use PluginProof\Analysis;
use PluginProof\Code\Literal;
use PluginProof\Entry\Guard;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;

/**
 * Capabilities as declared in db/access.php and as used in the code.
 */
final class CapabilityRules
{
    public function __construct(private readonly Analysis $analysis, private readonly Collector $findings)
    {
    }

    public function run(): void
    {
        $file = $this->analysis->code->files['db/access.php'] ?? null;
        $plugin = $this->analysis->plugin;
        $prefix = $plugin->type() . '/' . $plugin->name() . ':';
        $declared = $file === null ? [] : Literal::assigned($file->statements, 'capabilities');
        $silent = [];
        foreach ($declared as $name => $definition) {
            $writes = is_array($definition) && ($definition['captype'] ?? '') === 'write';
            if ($writes && !array_key_exists('riskbitmask', $definition) && !str_ends_with((string) $name, 'addinstance')) {
                $silent[] = (string) $name;
            }
        }
        if ($silent !== []) {
            $this->findings->add(new Finding(
                'capability-risk',
                Finding::NOTE,
                Finding::TRACED,
                'db/access.php',
                $this->line('db/access.php', $silent[0]),
                'These capabilities allow changes and name no risk: ' . implode(', ', $silent),
                'risks',
                [],
                'Set riskbitmask to what a capability can really reach, for example RISK_SPAM or RISK_DATALOSS.'
            ));
        }
        foreach ($this->analysis->code->units as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                if (!$call->isFunction('require_capability', 'has_capability')) {
                    continue;
                }
                $name = $this->analysis->code->constant($call->argument(0), $unit->class);
                if (is_string($name) && str_starts_with($name, $prefix) && !array_key_exists($name, $declared)) {
                    $this->findings->add(new Finding(
                        'unknown-capability',
                        Finding::MEDIUM,
                        Finding::TRACED,
                        $unit->file->path,
                        $call->line(),
                        "The capability $name is not declared in db/access.php, so the check fails for everybody but "
                            . 'administrators',
                        $name,
                        [],
                        'Declare it, or correct the name.'
                    ));
                }
            }
        }
    }

    private function line(string $path, string $text): int
    {
        foreach (explode("\n", $this->analysis->plugin->read($path)) as $number => $line) {
            if (str_contains($line, $text)) {
                return $number + 1;
            }
        }
        return 1;
    }
}
