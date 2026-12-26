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
 * Writes to variables and objects, with branches: what two branches write is joined when they meet again.
 */
final class Store
{
    /** @var array<int, array<string, array{Value, string|int, ?Value}>> Old values, one list for each open branch. */
    private array $logs = [];

    public function write(Value $holder, string|int $field, Value $value): void
    {
        $level = count($this->logs) - 1;
        if ($level >= 0) {
            $key = spl_object_id($holder) . ':' . $field;
            $this->logs[$level][$key] ??= [$holder, $field, $holder->fields[$field] ?? null];
        }
        $holder->fields[$field] = $value;
    }

    public function begin(): void
    {
        $this->logs[] = [];
    }

    /**
     * Ends a branch, takes its writes back and returns them.
     *
     * @return array<string, array{Value, string|int, ?Value, Value}> Holder, field, old and new value.
     */
    public function end(): array
    {
        $changes = [];
        foreach (array_pop($this->logs) ?? [] as $key => [$holder, $field, $old]) {
            $changes[$key] = [$holder, $field, $old, $holder->fields[$field]];
            if ($old === null) {
                unset($holder->fields[$field]);
            } else {
                $holder->fields[$field] = $old;
            }
        }
        return $changes;
    }

    /**
     * Joins the writes of branches of which one was taken.
     *
     * @param array<int, array<string, array{Value, string|int, ?Value, Value}>> $branches
     */
    public function merge(array $branches): void
    {
        $touched = [];
        foreach ($branches as $changes) {
            $touched += $changes;
        }
        foreach ($touched as $key => [$holder, $field, $old]) {
            $values = array_map(static fn(array $changes): ?Value => $changes[$key][3] ?? $old, $branches);
            $this->write($holder, $field, Value::join(...array_values($values)));
        }
    }
}
