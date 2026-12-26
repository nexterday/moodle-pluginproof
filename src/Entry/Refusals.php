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

namespace PluginProof\Entry;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;

/**
 * Checks that end the request when they fail: "if (!is_siteadmin()) { die; }" or "is_siteadmin() || die".
 */
final class Refusals
{
    private const TOKEN = '/(token|secret|api_?key|signature)/i';

    /**
     * Calls whose answer decides whether the code goes on.
     *
     * @param Node[] $statements
     * @return array<int, true> By object id of the call.
     */
    public static function in(array $statements): array
    {
        $result = [];
        foreach ((new NodeFinder())->find($statements, static fn(Node $n): bool => true) as $node) {
            $needed = [];
            if ($node instanceof Stmt\If_ && self::stops($node->stmts)) {
                $needed = self::denied($node->cond);
            } elseif ($node instanceof Expr\BinaryOp\BooleanOr || $node instanceof Expr\BinaryOp\LogicalOr) {
                $needed = self::ends($node->right) ? [$node->left] : [];
            }
            foreach ($needed as $call) {
                if ($call instanceof Expr\CallLike) {
                    $result[spl_object_id($call)] = true;
                }
            }
        }
        return $result;
    }

    /**
     * A comparison with a token that ends the request when the token is wrong.
     *
     * @param Node[] $statements
     */
    public static function wrongToken(array $statements): ?Node
    {
        foreach ((new NodeFinder())->findInstanceOf($statements, Stmt\If_::class) as $if) {
            $cond = $if->cond;
            $differs = $cond instanceof Expr\BinaryOp\NotIdentical || $cond instanceof Expr\BinaryOp\NotEqual;
            if ($differs && self::isToken($cond->left) && self::isToken($cond->right) && self::stops($if->stmts)) {
                return $cond;
            }
        }
        return null;
    }

    /**
     * @param Stmt[] $statements
     */
    public static function stops(array $statements): bool
    {
        $end = $statements === [] ? null : $statements[count($statements) - 1];
        return $end instanceof Stmt\Return_ || $end instanceof Stmt\Expression && self::ends($end->expr);
    }

    private static function ends(Expr $expr): bool
    {
        return $expr instanceof Expr\Exit_ || $expr instanceof Expr\Throw_
            || $expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
            && in_array($expr->name->toLowerString(), ['print_error', 'redirect'], true);
    }

    /**
     * What must be true for the code after "if ($condition) { die; }".
     *
     * @return Expr[]
     */
    private static function denied(Expr $condition): array
    {
        if ($condition instanceof Expr\BinaryOp\BooleanOr) {
            return [...self::denied($condition->left), ...self::denied($condition->right)];
        }
        return $condition instanceof Expr\BooleanNot ? [$condition->expr] : [];
    }

    private static function isToken(Expr $expr): bool
    {
        while ($expr instanceof Expr\PropertyFetch || $expr instanceof Expr\ArrayDimFetch) {
            $name = $expr instanceof Expr\PropertyFetch ? $expr->name : null;
            if ($name instanceof Node\Identifier && preg_match(self::TOKEN, $name->name)) {
                return true;
            }
            $expr = $expr->var;
        }
        return $expr instanceof Expr\Variable && is_string($expr->name) && preg_match(self::TOKEN, $expr->name) === 1;
    }
}
