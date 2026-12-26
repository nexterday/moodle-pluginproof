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
use PluginProof\Core\Knowledge;
use PhpParser\NodeFinder;

/**
 * Finds out which function or method of the plugin a call reaches.
 */
final class CallResolver
{
    /** Variables that hold objects of Moodle. */
    private const GLOBALS = ['OUTPUT', 'PAGE', 'CFG', 'SESSION', 'USER', 'COURSE', 'SITE', 'mform'];

    /** Method names that say nothing about the class. */
    private const COMMON = [
        'get', 'set', 'add', 'execute', 'create', 'delete', 'update', 'save', 'load', 'render', 'display', 'build',
        'instance', 'definition', 'validation', 'get_name', 'get_data', 'get_records', 'get_record', 'set_data',
        'export_for_template', 'out', 'run', 'is_enabled', 'count', 'close', 'current', 'key', 'next', 'valid',
        'get_id', 'get_context', 'get_content', 'get_config', 'trigger', 'init', 'format', 'find', 'list', 'all',
    ];

    /** @var array<string, array<string, string>> Classes of the variables of each unit. */
    private array $types = [];

    /** @var array<string, Call[]> */
    private array $calls = [];

    private readonly NodeFinder $finder;

    /** @var array<string, ?string> */
    private array $returnTypes = [];

    public function __construct(private readonly CodeBase $code)
    {
        $this->finder = new NodeFinder();
    }

    /**
     * The files of this plugin that a unit includes, such as a common beginning of all pages.
     *
     * @return Unit[]
     */
    public function includes(Unit $unit): array
    {
        $result = [];
        /** @var Expr\Include_ $node */
        foreach ($this->finder->findInstanceOf($unit->statements, Expr\Include_::class) as $node) {
            $target = $this->included($unit, $node);
            if ($target !== null && $target !== $unit) {
                $result[] = $target;
            }
        }
        return $result;
    }

    /**
     * The path is mostly a constant or a variable and a text, and only the text is needed.
     */
    public function included(Unit $unit, Expr\Include_ $node): ?Unit
    {
        $text = '';
        /** @var Node\Scalar\String_ $string */
        foreach ($this->finder->findInstanceOf([$node->expr], Node\Scalar\String_::class) as $string) {
            $text .= $string->value;
        }
        if (!str_ends_with($text, '.php') || preg_match('~(^|/)config\.php$~', $text)) {
            return null;
        }
        $place = strrpos($text, '/' . $this->code->plugin->name() . '/');
        if ($place !== false) {
            return $this->code->units['file:' . substr($text, $place + strlen($this->code->plugin->name()) + 2)] ?? null;
        }
        $parts = [];
        foreach (explode('/', dirname($unit->file->path) . '/' . $text) as $part) {
            if ($part === '..') {
                array_pop($parts);
            } elseif ($part !== '' && $part !== '.') {
                $parts[] = $part;
            }
        }
        return $this->code->units['file:' . implode('/', $parts)] ?? null;
    }

    /**
     * All calls in a unit in the order of the source, including those in closures.
     *
     * @return Call[]
     */
    public function calls(Unit $unit): array
    {
        if (!isset($this->calls[$unit->id])) {
            $nodes = $this->finder->find($unit->statements, static fn(Node $node): bool => $node instanceof Expr\CallLike);
            $this->calls[$unit->id] = [];
            foreach ($nodes as $node) {
                if ($node instanceof Expr\CallLike) {
                    $this->calls[$unit->id][] = $this->describe($unit, $node);
                }
            }
        }
        return $this->calls[$unit->id];
    }

    /**
     * Whether a method belongs to a form. The class is unknown when its name is put together at run time.
     */
    public function isForm(Call $call): bool
    {
        if ($call->class !== null) {
            return $this->code->isA($call->class, 'moodleform');
        }
        $holder = $call->node instanceof Expr\MethodCall ? $call->node->var : null;
        $name = $holder instanceof Expr\PropertyFetch || $holder instanceof Expr\Variable ? $holder->name : null;
        return $call->target === null && preg_match('/form$/i', $name instanceof Node\Identifier ? $name->name
            : (is_string($name) ? $name : '')) === 1;
    }

    public function describe(Unit $unit, Expr\CallLike $node): Call
    {
        if ($node instanceof Expr\FuncCall) {
            if (!$node->name instanceof Node\Name) {
                return new Call($node, '', null, null);
            }
            $name = strtolower($node->name->getLast());
            $full = $node->name->getAttribute('namespacedName');
            $target = $full instanceof Node\Name ? $this->code->functions[$full->toLowerString()] ?? null : null;
            return new Call($node, $name, null, $target ?? $this->ownFunction($node->name->toLowerString()));
        }
        if ($node instanceof Expr\New_) {
            $class = $node->class instanceof Node\Name ? $this->className($unit, $node->class) : null;
            return new Call($node, '__construct', $class, $this->code->method($class, '__construct'));
        }
        if ($node instanceof Expr\StaticCall) {
            $class = $node->class instanceof Node\Name ? $this->className($unit, $node->class) : null;
            $name = $node->name instanceof Node\Identifier ? $node->name->toLowerString() : '';
            return new Call($node, $name, $class, $this->code->method($class, $name));
        }
        if ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            $name = $node->name instanceof Node\Identifier ? $node->name->toLowerString() : '';
            $class = $this->typeOf($unit, $node->var);
            $target = $this->code->method($class, $name);
            $guessed = false;
            // $OUTPUT->confirm() is never the confirm() of a class in the plugin.
            $isGlobal = $node->var instanceof Expr\Variable && in_array($node->var->name, self::GLOBALS, true);
            $isOpen = $target === null && $class === null && !$isGlobal;
            if ($isOpen && $name !== '' && !in_array($name, self::COMMON, true)) {
                $candidates = $this->code->methodsNamed($name);
                if (count($candidates) === 1) {
                    $target = $candidates[0];
                    $guessed = true;
                }
            }
            return new Call($node, $name, $class, $target, $guessed);
        }
        return new Call($node, '', null, null);
    }

    /**
     * The class of an expression in lower case, or null.
     */
    public function typeOf(Unit $unit, Expr $expr): ?string
    {
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            if ($expr->name === 'this') {
                return $unit->class?->key();
            }
            if ($expr->name === 'DB') {
                return 'moodle_database';
            }
            return $this->variableTypes($unit)[$expr->name] ?? null;
        }
        if ($expr instanceof Expr\PropertyFetch || $expr instanceof Expr\NullsafePropertyFetch) {
            $class = $this->typeOf($unit, $expr->var);
            return $expr->name instanceof Node\Identifier ? $this->propertyType($class, $expr->name->toString()) : null;
        }
        if ($expr instanceof Expr\StaticPropertyFetch && $expr->class instanceof Node\Name) {
            $name = $expr->name instanceof Node\VarLikeIdentifier ? $expr->name->toString() : '';
            return $this->propertyType($this->className($unit, $expr->class), $name);
        }
        if ($expr instanceof Expr\New_) {
            return $expr->class instanceof Node\Name ? $this->className($unit, $expr->class) : null;
        }
        if ($expr instanceof Expr\Clone_) {
            return $this->typeOf($unit, $expr->expr);
        }
        if ($expr instanceof Expr\Assign) {
            return $this->typeOf($unit, $expr->expr);
        }
        if ($expr instanceof Expr\Ternary) {
            return ($expr->if !== null ? $this->typeOf($unit, $expr->if) : null) ?? $this->typeOf($unit, $expr->else);
        }
        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->typeOf($unit, $expr->left) ?? $this->typeOf($unit, $expr->right);
        }
        if ($expr instanceof Expr\CallLike) {
            $call = $this->describe($unit, $expr);
            $type = $call->target === null ? null : $this->returnType($call->target);
            if ($type === 'self' || $type === 'static') {
                return $call->class ?? $call->target->class?->key();
            }
            return $type;
        }
        return null;
    }

    /**
     * Older code declares no return type. The class is then taken from the returned values, if they agree.
     */
    private function returnType(Unit $unit): ?string
    {
        $declared = $unit->node?->getReturnType();
        if ($declared !== null) {
            return CodeBase::typeName($declared);
        }
        if (array_key_exists($unit->id, $this->returnTypes)) {
            return $this->returnTypes[$unit->id];
        }
        // Stays null while the function is looked at, because functions can call each other.
        $this->returnTypes[$unit->id] = null;
        $types = [];
        /** @var Node\Stmt\Return_ $return */
        foreach ($this->finder->findInstanceOf($unit->statements, Node\Stmt\Return_::class) as $return) {
            $type = $return->expr === null ? null : $this->typeOf($unit, $return->expr);
            if ($type !== null && $this->code->classInfo($type) !== null) {
                $types[$type] = true;
            }
        }
        return $this->returnTypes[$unit->id] = count($types) === 1 ? (string) array_key_first($types) : null;
    }

    public function className(Unit $unit, Node\Name $name): ?string
    {
        return match ($name->toLowerString()) {
            'self', 'static' => $unit->class?->key(),
            'parent' => $unit->class?->parent === null ? null : strtolower($unit->class->parent),
            default => $name->toLowerString(),
        };
    }

    private function propertyType(?string $class, string $property): ?string
    {
        for ($depth = 0; $class !== null && $depth < 10; $depth++) {
            $info = $this->code->classInfo($class);
            if ($info === null) {
                return null;
            }
            if (isset($info->propertyTypes[$property])) {
                return $info->propertyTypes[$property];
            }
            $class = $info->parent;
        }
        return null;
    }

    /**
     * @return array<string, string>
     */
    private function variableTypes(Unit $unit): array
    {
        if (isset($this->types[$unit->id])) {
            return $this->types[$unit->id];
        }
        $this->types[$unit->id] = [];
        foreach ($unit->params() as $param) {
            $type = CodeBase::typeName($param->type);
            if ($type !== null && $param->var instanceof Expr\Variable && is_string($param->var->name)) {
                $this->types[$unit->id][$param->var->name] = in_array($type, ['self', 'static'], true)
                    ? (string) $unit->class?->key() : $type;
            }
        }
        /** @var Node[] $nodes */
        $nodes = $this->finder->find($unit->statements, static fn(Node $node): bool => $node instanceof Expr\Assign
            || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction);
        foreach ($nodes as $node) {
            if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
                foreach ($node->params as $param) {
                    $type = CodeBase::typeName($param->type);
                    if ($type !== null && $param->var instanceof Expr\Variable && is_string($param->var->name)) {
                        $this->types[$unit->id][$param->var->name] ??= $type;
                    }
                }
            } elseif ($node instanceof Expr\Assign && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
                $type = $this->typeOf($unit, $node->expr);
                if ($type !== null) {
                    $this->types[$unit->id][$node->var->name] = $type;
                }
            }
        }
        return $this->types[$unit->id];
    }

    /**
     * Some plugins bring replacements of Moodle functions for tests or for use without Moodle. On a site, the real
     * function runs.
     */
    private function ownFunction(string $name): ?Unit
    {
        $unit = $this->code->functions[$name] ?? null;
        if ($unit === null || str_starts_with($name, $this->code->plugin->name())) {
            return $unit;
        }
        $versions = Knowledge::all();
        $last = end($versions);
        return $last !== false && isset($last->functions[$name]) ? null : $unit;
    }
}
