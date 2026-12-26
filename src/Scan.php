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

use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Flow\Scanner;
use PluginProof\Plugin\Plugin;
use PluginProof\Rule\AccessRules;
use PluginProof\Rule\CapabilityRules;
use PluginProof\Rule\CodeRules;
use PluginProof\Rule\CoreRules;
use PluginProof\Rule\LibraryRules;
use PluginProof\Rule\OwnRules;
use PluginProof\Rule\PrivacyRules;
use PluginProof\Rule\TextRules;

/**
 * Runs all rules over one plugin.
 */
final class Scan
{
    /** @var Finding[] */
    public readonly array $findings;

    /** @var string[] What was not checked, and why. */
    public readonly array $gaps;

    public readonly Analysis $analysis;

    /**
     * @param (callable(string, string, string): ?array<mixed>)|null $ask See LibraryRules.
     */
    public function __construct(public readonly Plugin $plugin, ?callable $ask = null, ?OwnRules $own = null)
    {
        $this->analysis = new Analysis($plugin);
        $collector = new Collector();
        $scanner = new Scanner($this->analysis, $collector);
        $scanner->run();
        (new AccessRules($this->analysis, $collector))->run();
        (new CapabilityRules($this->analysis, $collector))->run();
        (new PrivacyRules($this->analysis, $collector))->run();
        (new CodeRules($this->analysis, $collector))->run();
        (new TextRules($this->analysis, $collector))->run();
        $core = new CoreRules($this->analysis, $collector);
        $core->run();
        $libraries = new LibraryRules($plugin, $collector, $ask);
        $libraries->run();
        foreach ($own?->run($this->analysis) ?? [] as $finding) {
            $collector->add($finding);
        }
        $this->findings = $collector->all();
        $this->gaps = [...$this->analysis->code->errors, ...$scanner->errors, ...$core->gaps, ...$libraries->gaps];
    }
}
