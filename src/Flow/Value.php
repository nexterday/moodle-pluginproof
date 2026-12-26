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

use PhpParser\Node\Expr;
use PluginProof\Code\Unit;

/**
 * What is known about a value: how its text is escaped, and what its parts are.
 *
 * A value without states is harmless, such as a number or a constant. The states are:
 * - raw: any text, may hold markup.
 * - plain: text without tags, may hold quotation marks and ampersands.
 * - html: cleaned HTML. Harmless between tags, not inside of an attribute.
 * - formatted: the same, but numeric entities written by a person are still in it, as after format_string().
 * - entity: such text after decoding. "&#60;" has become a real "<".
 * - unknown: nothing is known.
 * - esc:<state>: after s() or {{name}}, which leave numeric entities alone.
 * - full:<state>: after htmlspecialchars(), which escapes everything.
 *
 * A browser that reads an attribute takes one level of escaping away.
 */
final class Value
{
    public const RAW = 'raw';
    public const PLAIN = 'plain';
    public const HTML = 'html';
    public const FORMATTED = 'formatted';
    public const ENTITY = 'entity';
    public const UNKNOWN = 'unknown';
    public const ESCAPED = 'esc:';
    public const FULL = 'full:';

    /** States that must not be added to a page as HTML. */
    public const UNSAFE = [self::RAW, self::ENTITY];

    /** States that can end an attribute. */
    public const QUOTES = [self::RAW, self::ENTITY, self::PLAIN, self::HTML, self::FORMATTED];

    private const MAX_CONSTANTS = 12;

    /** @var array<string, Origin> */
    public array $states = [];

    /** @var array<array-key, Value> Fields of an object or entries of an array. */
    public array $fields = [];

    /** What entries with a computed key hold. */
    public ?Value $items = null;

    /** Class of an object, in lower case. */
    public ?string $class = null;

    /** Table that a database record comes from. */
    public ?string $table = null;

    /** Objects are shared, arrays are copied. */
    public bool $shared = false;

    /** @var array<int, string|int> Possible constant values, for names of templates and keys. */
    public array $constants = [];

    /** The value before json_encode(). */
    public ?Value $json = null;

    public Expr\Closure|Expr\ArrowFunction|null $closure = null;

    public ?Unit $closureUnit = null;

    /** Variables that a closure can see. */
    public ?Value $closureFrame = null;

    public static function safe(string|int|null $constant = null): self
    {
        $value = new self();
        if ($constant !== null) {
            $value->constants = [$constant];
        }
        return $value;
    }

    public static function of(string $state, Origin $origin): self
    {
        $value = new self();
        $value->states[$state] = $origin;
        return $value;
    }

    public static function unknown(): self
    {
        return self::of(self::UNKNOWN, new Origin(Origin::CORE, 'unknown', '', 0, false));
    }

    public static function object(?string $class = null): self
    {
        $value = new self();
        $value->class = $class;
        $value->shared = true;
        return $value;
    }

    public function isUnknown(): bool
    {
        return isset($this->states[self::UNKNOWN]);
    }

    public function has(string ...$states): bool
    {
        return array_intersect($states, array_keys($this->states)) !== [];
    }

    public function isStructure(): bool
    {
        return $this->fields !== [] || $this->items !== null || $this->table !== null || $this->class !== null;
    }

    public function constant(): string|int|null
    {
        return count($this->constants) === 1 ? $this->constants[0] : null;
    }

    /**
     * A copy with other states and nothing else, for functions that return text.
     *
     * @param callable(string): ?string $change Gets a state and returns the new one, or null when it is harmless.
     */
    public function text(callable $change, string $step = '', string $file = '', int $line = 0): self
    {
        $result = new self();
        foreach ($this->flatStates() as $state => $origin) {
            $new = $change($state);
            if ($new !== null && !isset($result->states[$new])) {
                $result->states[$new] = $step === '' ? $origin : $origin->through($step, $file, $line);
            }
        }
        return $result;
    }

    /**
     * The same value, reported as suspected only.
     */
    public function doubtful(): self
    {
        $copy = clone $this;
        $copy->states = array_map(static fn(Origin $o): Origin => $o->doubtful(), $this->states);
        return $copy;
    }

    /**
     * What s() does.
     */
    public function escaped(string $step = '', string $file = '', int $line = 0): self
    {
        return $this->text(static fn(string $s): string => self::escape($s), $step, $file, $line);
    }

    public static function escape(string $state, string $how = self::ESCAPED): string
    {
        return $state === self::UNKNOWN || substr_count($state, ':') > 3 ? $state : $how . $state;
    }

    public static function levels(string $state): int
    {
        return substr_count($state, ':');
    }

    /**
     * The state without any escaping.
     */
    public static function inner(string $state): string
    {
        return str_replace([self::ESCAPED, self::FULL], '', $state);
    }

    /**
     * What a browser does when a script reads an attribute.
     */
    public static function decode(string $state): string
    {
        if (str_starts_with($state, self::FULL)) {
            return substr($state, strlen(self::FULL));
        }
        if (str_starts_with($state, self::ESCAPED)) {
            $rest = substr($state, strlen(self::ESCAPED));
            return $rest === self::FORMATTED || self::levels($rest) > 0 ? self::ENTITY : $rest;
        }
        return $state;
    }

    /**
     * States of the text and of all parts, as if the value were joined to one text.
     *
     * @return array<string, Origin>
     */
    public function flatStates(int $depth = 0): array
    {
        $states = $this->states;
        if ($depth < 5) {
            foreach ($this->fields as $name => $part) {
                $found = $part->flatStates($depth + 1);
                // An object as text: the tool lost track of the field that is really printed.
                $states += is_int($name) ? $found : array_map(static fn(Origin $o): Origin => $o->doubtful(), $found);
            }
            $states += $this->items?->flatStates($depth + 1) ?? [];
        }
        return $states;
    }

    /**
     * What a value can be when it is one of several.
     */
    public static function join(?self ...$values): self
    {
        $values = array_values(array_filter($values));
        if ($values === []) {
            return self::safe();
        }
        $first = $values[0];
        foreach ($values as $value) {
            if ($value !== $first) {
                return self::joinDifferent($values, 0);
            }
        }
        return $first;
    }

    /**
     * @param Value[] $values
     */
    private static function joinDifferent(array $values, int $depth): self
    {
        $result = new self();
        $constant = true;
        $fields = [];
        $items = [];
        foreach ($values as $value) {
            $result->states += $value->states;
            $result->class ??= $value->class;
            $result->table ??= $value->table;
            $result->json ??= $value->json;
            $result->shared = $result->shared || $value->shared;
            $result->closure ??= $value->closure;
            $result->closureUnit ??= $value->closureUnit;
            $result->closureFrame ??= $value->closureFrame;
            $constant = $constant && $value->constants !== [];
            $result->constants = array_values(array_unique([...$result->constants, ...$value->constants], SORT_REGULAR));
            foreach ($value->fields as $key => $field) {
                $fields[$key][] = $field;
            }
            if ($value->items !== null) {
                $items[] = $value->items;
            }
        }
        if (!$constant || count($result->constants) > self::MAX_CONSTANTS) {
            $result->constants = [];
        }
        if ($depth < 4) {
            foreach ($fields as $key => $list) {
                $result->fields[$key] = self::joinParts($list, $depth);
            }
            if ($items !== []) {
                $result->items = self::joinParts($items, $depth);
            }
        }
        return $result;
    }

    /**
     * Branches mostly leave the parts of a value alone, so the same part is often there twice.
     *
     * @param non-empty-list<Value> $list
     */
    private static function joinParts(array $list, int $depth): self
    {
        $different = [];
        foreach ($list as $value) {
            $different[spl_object_id($value)] = $value;
        }
        return count($different) === 1 ? $list[0] : self::joinDifferent(array_values($different), $depth + 1);
    }

    /**
     * Copy for an assignment: arrays are copied, objects stay the same.
     */
    public function copied(): self
    {
        return $this->shared || $this->fields === [] && $this->items === null ? $this : clone $this;
    }

    /**
     * Short text that is equal for values that lead to the same result.
     */
    public function signature(int $depth = 0): string
    {
        $text = implode(',', array_keys($this->states)) . '/' . implode(',', $this->constants)
            . '/' . $this->class . '/' . $this->table . ($this->closure !== null ? spl_object_id($this->closure) : '');
        foreach ($this->states as $origin) {
            $text .= '~' . $origin->key();
        }
        if ($depth < 4) {
            foreach ($this->fields as $key => $field) {
                $text .= ';' . $key . '=' . $field->signature($depth + 1);
            }
            $text .= $this->items === null ? '' : ';*=' . $this->items->signature($depth + 1);
        } else {
            $text .= '#' . count($this->fields);
        }
        return $depth === 0 ? md5($text) : $text;
    }
}
