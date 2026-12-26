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

namespace PluginProof\Proof;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeFinder;
use PluginProof\Code\CodeBase;
use PluginProof\Code\Unit;

/**
 * Values that the plugin itself compares a field with, such as 'open' for $row->state.
 *
 * A made-up value in such a field stops most pages with an error, and then nothing is known about them.
 */
final class Choices
{
    /** @var array<string, array<int, string|int>> Values by field. */
    private array $values = [];

    public function __construct(private readonly CodeBase $code)
    {
        foreach ($code->units as $unit) {
            if (preg_match('~^(tests|lang)/~', $unit->file->path)) {
                continue;
            }
            $finder = new NodeFinder();
            foreach ($finder->findInstanceOf($unit->statements, Expr::class) as $expr) {
                $this->look($expr, $unit);
            }
            foreach ($finder->findInstanceOf($unit->statements, Node\Stmt\Switch_::class) as $switch) {
                foreach ($switch->cases as $case) {
                    if ($case->cond !== null) {
                        $this->add($switch->cond, $case->cond, $unit);
                    }
                }
            }
        }
    }

    private function look(Expr $expr, Unit $unit): void
    {
        if (
            $expr instanceof Expr\BinaryOp\Identical || $expr instanceof Expr\BinaryOp\Equal
            || $expr instanceof Expr\BinaryOp\NotIdentical || $expr instanceof Expr\BinaryOp\NotEqual
        ) {
            $this->add($expr->left, $expr->right, $unit);
            $this->add($expr->right, $expr->left, $unit);
        } elseif (
            $expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
            && $expr->name->toLowerString() === 'in_array' && count($expr->getArgs()) > 1
        ) {
            $list = $expr->getArgs()[1]->value;
            if ($list instanceof Expr\ClassConstFetch && $list->name instanceof Node\Identifier) {
                $class = $list->class instanceof Node\Name && $list->class->toLowerString() !== 'self'
                    ? $this->code->classInfo($list->class->toString()) : $unit->class;
                $list = $class?->constants[$list->name->toString()] ?? null;
            }
            foreach ($list instanceof Expr\Array_ ? $list->items : [] as $item) {
                $this->add($expr->getArgs()[0]->value, $item->value, $unit);
            }
        } elseif ($expr instanceof Expr\Match_) {
            foreach ($expr->arms as $arm) {
                foreach ($arm->conds ?? [] as $cond) {
                    $this->add($expr->cond, $cond, $unit);
                }
            }
        }
    }

    private function add(Expr $field, Expr $value, Unit $unit): void
    {
        $name = $field instanceof Expr\PropertyFetch && $field->name instanceof Node\Identifier
            ? $field->name->toString() : '';
        $found = $name === '' ? null : $this->code->constant($value, $unit->class);
        if ((is_string($found) && $found !== '') || is_int($found)) {
            if (!in_array($found, $this->values[$name] ?? [], true)) {
                $this->values[$name][] = $found;
            }
        }
    }

    /**
     * @return array<string, array<int, string|int>>
     */
    public function all(): array
    {
        return $this->values;
    }
}
