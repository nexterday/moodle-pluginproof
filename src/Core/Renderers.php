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

namespace PluginProof\Core;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;

/**
 * What the methods of a renderer call. Themes copy such methods and miss later changes.
 */
final class Renderers
{
    /** Names that mean the same check, by what they protect. */
    public const CHECKS = [
        'escaping' => ['s', 'format_string', 'format_text', 'clean_text', 'htmlspecialchars', 'clean_param'],
        'a capability check' => ['has_capability', 'require_capability', 'has_any_capability', 'has_all_capabilities'],
        'a check of the visibility' => ['uservisible', 'is_uservisible', 'is_visible_on_course_page', 'can_access_course'],
        'the session key' => ['sesskey', 'require_sesskey', 'confirm_sesskey'],
    ];

    /**
     * Methods of all renderers in a file.
     *
     * @param Node[] $statements With full names.
     * @return array<string, array{parent: string, methods: array<string, string[]>}> By name of the class.
     */
    public static function in(array $statements): array
    {
        $result = [];
        foreach ((new NodeFinder())->findInstanceOf($statements, Stmt\Class_::class) as $class) {
            $name = $class->namespacedName?->toLowerString() ?? '';
            if (!str_ends_with($name, 'renderer')) {
                continue;
            }
            $methods = [];
            foreach ($class->getMethods() as $method) {
                $methods[$method->name->toLowerString()] = self::calls($method->stmts ?? []);
            }
            ksort($methods);
            $result[$name] = ['parent' => $class->extends?->toLowerString() ?? '', 'methods' => $methods];
        }
        return $result;
    }

    /**
     * Names of called functions and methods, and of properties that say who may see something.
     *
     * @param Node[] $statements
     * @return string[]
     */
    public static function calls(array $statements): array
    {
        $names = [];
        foreach ((new NodeFinder())->find($statements, static fn(Node $n): bool => true) as $node) {
            $name = match (true) {
                $node instanceof Expr\FuncCall, $node instanceof Expr\MethodCall, $node instanceof Expr\StaticCall,
                $node instanceof Expr\NullsafeMethodCall => $node->name,
                $node instanceof Expr\PropertyFetch => $node->name instanceof Node\Identifier
                    && $node->name->toLowerString() === 'uservisible' ? $node->name : null,
                default => null,
            };
            if ($name instanceof Node\Name) {
                $names[strtolower($name->getLast())] = true;
            } elseif ($name instanceof Node\Identifier) {
                $names[$name->toLowerString()] = true;
            }
        }
        ksort($names);
        return array_map(strval(...), array_keys($names));
    }

    /**
     * How much two methods have in common, from 0 to 1.
     *
     * @param string[] $one
     * @param string[] $other
     */
    public static function likeness(array $one, array $other): float
    {
        $all = count(array_unique([...$one, ...$other]));
        return $all === 0 ? 0.0 : count(array_intersect($one, $other)) / $all;
    }
}
