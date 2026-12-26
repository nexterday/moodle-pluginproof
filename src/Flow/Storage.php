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

/**
 * Remembers how the plugin escapes what it writes into its own tables.
 */
final class Storage
{
    /** @var array<string, array<string, Value>> */
    private array $written = [];

    /** @var array<string, array<string, Value>> */
    private array $previous = [];

    /**
     * Starts another pass over the code. Reading uses what the last pass has seen.
     */
    public function nextPass(): void
    {
        $this->previous = $this->written;
        $this->written = [];
    }

    public function write(string $table, string $field, Value $value): void
    {
        $known = $this->written[$table][$field] ?? null;
        $text = new Value();
        $text->states = $value->json !== null ? [] : $value->flatStates();
        $text->json = $value->json;
        $text->constants = $value->constants;
        $this->written[$table][$field] = $known === null ? $text : Value::join($known, $text);
    }

    public function read(string $table, string $field): ?Value
    {
        return $this->previous[$table][$field] ?? null;
    }
}
