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

namespace PluginProof\Code;

use PhpParser\Node;
use PhpParser\Node\Expr;

/**
 * A call and, if it stays inside of the plugin, the code it reaches.
 */
final class Call
{
    /**
     * @param string $name Function or method in lower case, empty when it is only known at run time.
     * @param string|null $class Class in lower case, null for functions and unknown objects.
     * @param bool $guessed The target was found by its unique name only.
     */
    public function __construct(
        public readonly Expr\CallLike $node,
        public readonly string $name,
        public readonly ?string $class,
        public readonly ?Unit $target,
        public readonly bool $guessed = false,
    ) {
    }

    /**
     * The expression of an argument by position or name.
     */
    public function argument(int $position, string $name = ''): ?Expr
    {
        if ($this->node->isFirstClassCallable()) {
            return null;
        }
        foreach ($this->node->getArgs() as $index => $argument) {
            if ($argument->name === null ? $index === $position : $argument->name->toString() === $name) {
                return $argument->value;
            }
        }
        return null;
    }

    public function line(): int
    {
        return $this->node->getStartLine();
    }

    public function isFunction(string ...$names): bool
    {
        return $this->node instanceof Expr\FuncCall && in_array($this->name, $names, true);
    }

    public function isMethod(string ...$names): bool
    {
        return !$this->node instanceof Expr\FuncCall && in_array($this->name, $names, true);
    }

    /**
     * Whether this is a call on the global $DB object.
     */
    public function isDatabase(): bool
    {
        if (!$this->node instanceof Expr\MethodCall) {
            return false;
        }
        $object = $this->node->var;
        return $this->class === 'moodle_database'
            || ($object instanceof Expr\PropertyFetch && $object->name instanceof Node\Identifier
                && in_array(strtolower($object->name->toString()), ['db', 'database'], true));
    }
}
