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
use PhpParser\Node\Scalar;

/**
 * Evaluates constant expressions, such as the arrays in db/services.php, without running any code.
 */
final class Literal
{
    /**
     * @param Expr|null $expr Expression.
     * @param mixed $unknown Returned for everything that is not constant.
     */
    public static function value(?Expr $expr, mixed $unknown = null): mixed
    {
        if ($expr instanceof Scalar\String_ || $expr instanceof Scalar\Int_ || $expr instanceof Scalar\Float_) {
            return $expr->value;
        }
        if ($expr instanceof Expr\ConstFetch) {
            return match (strtolower($expr->name->toString())) {
                'true' => true,
                'false' => false,
                'null' => null,
                default => $expr->name->getLast(),
            };
        }
        if ($expr instanceof Expr\ClassConstFetch && $expr->class instanceof Node\Name) {
            $constant = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
            return $constant === 'class' ? $expr->class->toString() : $expr->class->toString() . '::' . $constant;
        }
        if ($expr instanceof Expr\Array_) {
            $result = [];
            foreach ($expr->items as $item) {
                $value = self::value($item->value, $unknown);
                $key = $item->key === null ? null : self::value($item->key);
                if (is_string($key) || is_int($key)) {
                    $result[$key] = $value;
                } else {
                    $result[] = $value;
                }
            }
            return $result;
        }
        if ($expr instanceof Expr\BinaryOp\Concat) {
            $left = self::value($expr->left);
            $right = self::value($expr->right);
            return is_scalar($left) && is_scalar($right) ? $left . $right : $unknown;
        }
        return $unknown;
    }

    /**
     * The value given to a variable at the top level of a file.
     *
     * @param Node\Stmt[] $statements
     * @return array<array-key, mixed>
     */
    public static function assigned(array $statements, string $variable): array
    {
        $result = [];
        foreach ($statements as $statement) {
            if (!$statement instanceof Node\Stmt\Expression || !$statement->expr instanceof Expr\Assign) {
                continue;
            }
            $target = $statement->expr->var;
            if ($target instanceof Expr\Variable && $target->name === $variable) {
                $value = self::value($statement->expr->expr);
                $result = is_array($value) ? $value : [];
            } elseif (
                $target instanceof Expr\ArrayDimFetch && $target->var instanceof Expr\Variable
                && $target->var->name === $variable
            ) {
                $key = self::value($target->dim);
                $value = self::value($statement->expr->expr);
                if (is_string($key) || is_int($key)) {
                    $result[$key] = $value;
                } else {
                    $result[] = $value;
                }
            }
        }
        return $result;
    }
}
