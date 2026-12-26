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

/**
 * Comparisons with sesskey() by hand, such as "if ($key != sesskey())".
 */
final class KeyCheck
{
    /**
     * Whether an expression compares something with the session key, in any way.
     */
    public static function compares(Node $node): bool
    {
        return ($node instanceof Expr\BinaryOp\Equal || $node instanceof Expr\BinaryOp\Identical
            || $node instanceof Expr\BinaryOp\NotEqual || $node instanceof Expr\BinaryOp\NotIdentical)
            && (self::isKey($node->left) || self::isKey($node->right));
    }

    /**
     * Whether a condition is true when the key is wrong.
     */
    public static function refuses(Expr $condition): bool
    {
        if ($condition instanceof Expr\BinaryOp\BooleanOr) {
            return self::refuses($condition->left) || self::refuses($condition->right);
        }
        if ($condition instanceof Expr\BinaryOp\NotEqual || $condition instanceof Expr\BinaryOp\NotIdentical) {
            return self::compares($condition);
        }
        return $condition instanceof Expr\BooleanNot && $condition->expr instanceof Expr\FuncCall
            && $condition->expr->name instanceof Node\Name
            && $condition->expr->name->toLowerString() === 'confirm_sesskey';
    }

    private static function isKey(Expr $expr): bool
    {
        return $expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
            && $expr->name->toLowerString() === 'sesskey';
    }
}
