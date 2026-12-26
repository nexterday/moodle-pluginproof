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
use PluginProof\Code\CodeBase;

/**
 * Lines that are only reached with a valid session key.
 *
 * What a request sends there cannot come from the link of a stranger, because nobody else knows the key.
 */
final class KeyedPlaces
{
    /** @var array<string, array<int, array{int, int}>> First and last line, by file. */
    private array $ranges = [];

    public function __construct(private readonly CodeBase $code)
    {
    }

    public function has(string $file, int $line): bool
    {
        if (!isset($this->ranges[$file])) {
            $this->ranges[$file] = [];
            foreach ($this->code->files as $path => $source) {
                if ($path === $file) {
                    $this->collect($source->statements, $file);
                }
            }
        }
        foreach ($this->ranges[$file] as [$first, $last]) {
            if ($line > $first && $line <= $last) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param Node[] $statements
     */
    private function collect(array $statements, string $file): void
    {
        if ($statements === []) {
            return;
        }
        $last = $statements[count($statements) - 1];
        foreach ($statements as $statement) {
            if ($this->demandsKey($statement)) {
                $this->ranges[$file][] = [$statement->getEndLine(), $last->getEndLine()];
            }
            // "if ($data = $form->get_data()) { ... }": forms ask for the key themselves.
            foreach ($statement instanceof Stmt\If_ ? [$statement, ...$statement->elseifs] : [] as $branch) {
                $value = $branch->cond instanceof Expr\Assign ? $branch->cond->expr : $branch->cond;
                $isForm = $value instanceof Expr\MethodCall && $value->name instanceof Node\Identifier
                    && $value->name->toLowerString() === 'get_data' && $value->args === [];
                if ($isForm && $branch->stmts !== []) {
                    $end = $branch->stmts[count($branch->stmts) - 1];
                    $this->ranges[$file][] = [$branch->getStartLine(), $end->getEndLine()];
                }
            }
            $this->inside($statement, $file);
        }
    }

    private function inside(Node $node, string $file): void
    {
        foreach ($node->getSubNodeNames() as $name) {
            $part = $node->{$name};
            if (is_array($part) && ($part[0] ?? null) instanceof Stmt) {
                $this->collect(array_values(array_filter($part, static fn(mixed $p): bool => $p instanceof Stmt)), $file);
            } else {
                foreach (is_array($part) ? $part : [$part] as $child) {
                    if ($child instanceof Node) {
                        $this->inside($child, $file);
                    }
                }
            }
        }
    }

    private function demandsKey(Node $statement): bool
    {
        if ($statement instanceof Stmt\Expression) {
            return self::isCall($statement->expr, 'require_sesskey');
        }
        if (!$statement instanceof Stmt\If_ || $statement->stmts === [] || !$this->refuses($statement->cond)) {
            return false;
        }
        $end = $statement->stmts[count($statement->stmts) - 1];
        return $end instanceof Stmt\Return_ || $end instanceof Stmt\Expression && ($end->expr instanceof Expr\Exit_
            || $end->expr instanceof Expr\Throw_ || self::isCall($end->expr, 'print_error', 'redirect'));
    }

    /**
     * Whether a condition is true when the key is wrong.
     */
    private function refuses(Expr $condition): bool
    {
        if ($condition instanceof Expr\BinaryOp\BooleanOr) {
            return $this->refuses($condition->left) || $this->refuses($condition->right);
        }
        return $condition instanceof Expr\BooleanNot && self::isCall($condition->expr, 'confirm_sesskey');
    }

    private static function isCall(Expr $expr, string ...$names): bool
    {
        return $expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
            && in_array($expr->name->toLowerString(), $names, true);
    }
}
