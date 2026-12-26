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

namespace PluginProof\Js;

/**
 * A node of the syntax tree of a script.
 */
final class Node
{
    public ?Node $parent = null;
    public ?Scope $scope = null;

    /** @param array<string, mixed> $data Child nodes, lists of them, and plain values. */
    private function __construct(public readonly string $type, public readonly int $line, private array $data)
    {
    }

    public static function from(\Peast\Syntax\Node\Node $source): self
    {
        $data = [];
        foreach (\Peast\Syntax\Utils::getNodeProperties($source) as $property) {
            $value = $source->{$property['getter']}();
            if (is_array($value)) {
                $value = array_map(
                    static fn(mixed $v): mixed => $v instanceof \Peast\Syntax\Node\Node ? self::from($v) : $v,
                    $value
                );
            } elseif ($value instanceof \Peast\Syntax\Node\Node) {
                $value = self::from($value);
            }
            $data[$property['name']] = $value;
        }
        if ($source instanceof \Peast\Syntax\Node\RegExpLiteral) {
            $data['pattern'] = $source->getPattern();
            $data['flags'] = $source->getFlags();
        }
        if ($source instanceof \Peast\Syntax\Node\TemplateElement) {
            $data['value'] = $source->getValue();
        }
        $node = new self($source->getType(), $source->getLocation()->getStart()->getLine(), $data);
        foreach ($node->children() as $child) {
            $child->parent = $node;
        }
        return $node;
    }

    public function get(string $name): ?self
    {
        $value = $this->data[$name] ?? null;
        return $value instanceof self ? $value : null;
    }

    /**
     * @return array<int, self|null>
     */
    public function list(string $name): array
    {
        $value = $this->data[$name] ?? null;
        if (!is_array($value)) {
            return [];
        }
        return array_map(static fn(mixed $v): ?self => $v instanceof self ? $v : null, array_values($value));
    }

    public function text(string $name): string
    {
        $value = $this->data[$name] ?? '';
        return is_scalar($value) ? (string) $value : '';
    }

    public function flag(string $name): bool
    {
        return ($this->data[$name] ?? false) === true;
    }

    /**
     * @return self[]
     */
    public function children(): array
    {
        $result = [];
        foreach ($this->data as $value) {
            foreach (is_array($value) ? $value : [$value] as $item) {
                if ($item instanceof self) {
                    $result[] = $item;
                }
            }
        }
        return $result;
    }

    public function isFunction(): bool
    {
        return in_array($this->type, ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'], true);
    }

    /**
     * The name of a property or method, when it is written in the code.
     */
    public function key(string $name): ?string
    {
        $key = $this->get($name);
        if ($key === null) {
            return null;
        }
        if ($key->type === 'Literal') {
            return $key->text('value');
        }
        return $this->flag('computed') || !in_array($key->type, ['Identifier', 'PrivateIdentifier'], true)
            ? null
            : $key->text('name');
    }
}
