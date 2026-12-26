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

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PluginProof\Code\CallResolver;
use PluginProof\Code\CodeBase;
use PluginProof\Code\Unit;
use PluginProof\Template\Runner;

/**
 * Runs the code of the plugin with descriptions of values instead of real ones.
 *
 * Each condition is followed both ways. Checks such as in_array() with a fixed list make a value harmless.
 */
final class Interpreter
{
    private ?int $memory = null;

    private const NORMAL = 0;
    private const LEFT_LOOP = 1;
    private const ENDED = 2;

    private const MAX_DEPTH = 14;
    private const MAX_CALLS = 30000;

    /** Nested loops that are followed twice, to see what one round leaves for the next. */
    private const MAX_LOOPS = 2;

    /** Statements for one entry point. */
    private const MAX_STATEMENTS = 60000;

    public readonly Store $store;

    private readonly CoreCalls $core;

    /** @var array<string, Value> Results of calls that change nothing outside. */
    private array $results = [];

    /** @var array<string, int> */
    private array $running = [];

    /** @var array<string, bool> */
    private array $changesObjects = [];

    /** @var array<string, bool> Units that were run at least once. */
    public array $visited = [];

    private int $callCount = 0;
    private int $loops = 0;
    private int $statements = 0;

    /** @var array<string, true> Units that were too large to be followed to the end. */
    public array $unfinished = [];

    /** @var array<string, Value> Arguments of scripts, by module and function. */
    public array $scripts = [];

    /** Static properties, by class and name. */
    private Value $statics;

    public function __construct(
        public readonly CodeBase $code,
        public readonly CallResolver $calls,
        public readonly World $world,
        private readonly Outputs $outputs,
    ) {
        $this->store = new Store();
        $this->statics = Value::object();
        $this->core = new CoreCalls($this, $world);
    }

    /**
     * What is left of a parameter after the check by its declared type.
     */
    public function validated(Value $type, Unit $unit, int $line, string $name): Value
    {
        return $this->core->validated($type, Value::unknown(), $unit->file->path, $line, $name);
    }

    public function nextPass(): void
    {
        $this->results = [];
        $this->callCount = 0;
        $this->statics = Value::object();
    }

    public function outputs(): Outputs
    {
        return $this->outputs;
    }

    public function useTemplates(Runner $templates): void
    {
        $this->core->templates = $templates;
    }

    /**
     * Remembers what a page hands over to a script.
     */
    public function rememberScript(string $module, string $function, Value $arguments): void
    {
        $key = $module . '::' . $function;
        $this->scripts[$key] = Value::join($this->scripts[$key] ?? null, $arguments);
    }

    private function isMemoryLow(): bool
    {
        $this->memory ??= (int) ini_parse_quantity((string) ini_get('memory_limit'));
        return $this->memory > 0 && memory_get_usage() > $this->memory * 0.7;
    }

    public function exhausted(): bool
    {
        return $this->callCount >= self::MAX_CALLS;
    }

    /**
     * Runs a function, a method or a file.
     *
     * @param array<array-key, Value> $arguments By position or name.
     */
    public function run(Unit $unit, array $arguments, ?Value $object = null, int $depth = 0, bool $html = true): Value
    {
        $busy = $this->running[$unit->id] ?? 0;
        if ($this->running === []) {
            $this->statements = 0;
            $this->loops = 0;
        }
        if ($busy > 1 || $depth > self::MAX_DEPTH || $this->callCount >= self::MAX_CALLS) {
            return Value::unknown();
        }
        $variables = Value::object();
        if ($object !== null) {
            $variables->fields['this'] = $object;
        }
        $repeatable = !$this->changesObjects($unit);
        $signature = $unit->id . ($html ? '' : '-') . '|' . ($object?->signature() ?? '');
        foreach ($unit->params() as $position => $param) {
            $name = $param->var instanceof Expr\Variable && is_string($param->var->name) ? $param->var->name : '';
            $value = $arguments[$name] ?? $arguments[$position] ?? null;
            if ($param->variadic) {
                $value = Functions::listOf(Value::join(...array_slice(array_values($arguments), $position)));
            }
            $value ??= $param->default !== null ? $this->constantExpression($param->default, $unit) : Value::unknown();
            $value = $this->typed($value, $param->type);
            $signature .= '|' . $value->signature();
            $variables->fields[$name] = $value->copied();
            if ($param->isPromoted() && $object !== null) {
                $this->store->write($object, $name, $value);
            }
        }
        if ($repeatable && isset($this->results[$signature])) {
            return $this->results[$signature];
        }
        $this->callCount++;
        $this->visited[$unit->id] = true;
        $this->running[$unit->id] = $busy + 1;
        $frame = new Frame($unit, $variables, $depth);
        $frame->html = $html;
        $this->block($unit->statements, $frame);
        $this->running[$unit->id] = $busy;
        if ($busy === 0) {
            unset($this->running[$unit->id]);
        }
        if ($this->running === [] && $this->statements > self::MAX_STATEMENTS) {
            $this->unfinished[$unit->id] = true;
        }
        $result = $frame->returned === [] ? Value::safe() : Value::join(...$frame->returned);
        $result = $this->typed($result, $unit->node?->getReturnType());
        return $this->results[$signature] = $result;
    }

    /**
     * A type such as int makes a value harmless.
     */
    private function typed(Value $value, ?Node $type): Value
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }
        if ($type instanceof Node\Identifier && in_array($type->toLowerString(), ['int', 'float', 'bool', 'void'], true)) {
            return $value->states === [] ? $value : Value::safe();
        }
        if ($type instanceof Node\Name && $value->isUnknown() && $value->class === null) {
            $result = Value::object($type->toLowerString());
            $result->states = $value->states;
            return $result;
        }
        return $value;
    }

    private function changesObjects(Unit $unit): bool
    {
        if (!isset($this->changesObjects[$unit->id])) {
            $this->changesObjects[$unit->id] = (new \PhpParser\NodeFinder())->findFirst(
                $unit->statements,
                static function (Node $node): bool {
                    if (!$node instanceof Expr\Assign && !$node instanceof Expr\AssignOp) {
                        return false;
                    }
                    $target = $node->var;
                    while ($target instanceof Expr\ArrayDimFetch) {
                        $target = $target->var;
                    }
                    return $target instanceof Expr\PropertyFetch || $target instanceof Expr\StaticPropertyFetch;
                }
            ) !== null;
        }
        return $this->changesObjects[$unit->id];
    }

    /**
     * @param Node\Stmt[] $statements
     */
    private function block(array $statements, Frame $frame): int
    {
        foreach ($statements as $statement) {
            $status = $this->statement($statement, $frame);
            if ($status !== self::NORMAL) {
                return $status;
            }
        }
        return self::NORMAL;
    }

    private function statement(Stmt $statement, Frame $frame): int
    {
        if ($this->statements++ > self::MAX_STATEMENTS) {
            return self::ENDED;
        }
        if ($this->statements % 256 === 0 && $this->isMemoryLow()) {
            // The report says that the scan is incomplete, which is better than no report.
            $this->callCount = self::MAX_CALLS;
            $this->statements = self::MAX_STATEMENTS + 1;
            return self::ENDED;
        }
        switch (true) {
            case $statement instanceof Stmt\Expression:
                $this->expression($statement->expr, $frame);
                return $statement->expr instanceof Expr\Exit_ || $statement->expr instanceof Expr\Throw_
                    || $this->core->endsRequest($statement->expr) ? self::ENDED : self::NORMAL;
            case $statement instanceof Stmt\Return_:
                $value = $statement->expr === null ? Value::safe() : $this->expression($statement->expr, $frame);
                $frame->returned[] = $value;
                $this->core->returned($frame, $value, $statement->getStartLine());
                return self::ENDED;
            case $statement instanceof Stmt\Echo_:
                foreach ($statement->exprs as $expr) {
                    $this->core->echoed($this->expression($expr, $frame), $frame, $expr->getStartLine());
                }
                return self::NORMAL;
            case $statement instanceof Stmt\If_:
                return $this->condition(
                    $statement->cond,
                    fn(): int => $this->block($statement->stmts, $frame),
                    fn(): int => $this->otherwise($statement, 0, $frame),
                    $frame
                );
            case $statement instanceof Stmt\Foreach_:
                return $this->each($statement, $frame);
            case $statement instanceof Stmt\For_:
                $this->expressions($statement->init, $frame);
                $this->loop(function () use ($statement, $frame): void {
                    $this->expressions($statement->cond, $frame);
                    $this->block($statement->stmts, $frame);
                    $this->expressions($statement->loop, $frame);
                });
                return self::NORMAL;
            case $statement instanceof Stmt\While_:
            case $statement instanceof Stmt\Do_:
                $this->loop(function () use ($statement, $frame): void {
                    $this->expression($statement->cond, $frame);
                    $this->block($statement->stmts, $frame);
                });
                return self::NORMAL;
            case $statement instanceof Stmt\Switch_:
                return $this->choose($statement, $frame);
            case $statement instanceof Stmt\TryCatch:
                return $this->attempt($statement, $frame);
            case $statement instanceof Stmt\Block:
                return $this->block($statement->stmts, $frame);
            case $statement instanceof Stmt\Break_:
            case $statement instanceof Stmt\Continue_:
                return self::LEFT_LOOP;
            case $statement instanceof Stmt\Unset_:
                return self::NORMAL;
            case $statement instanceof Stmt\Static_:
                foreach ($statement->vars as $variable) {
                    if (is_string($variable->var->name)) {
                        $this->store->write($frame->variables, $variable->var->name, Value::unknown());
                    }
                }
                return self::NORMAL;
            default:
                return self::NORMAL;
        }
    }

    /**
     * @param Expr[] $expressions
     */
    private function expressions(array $expressions, Frame $frame): void
    {
        foreach ($expressions as $expression) {
            $this->expression($expression, $frame);
        }
    }

    private function otherwise(Stmt\If_ $statement, int $number, Frame $frame): int
    {
        if (isset($statement->elseifs[$number])) {
            $branch = $statement->elseifs[$number];
            return $this->condition(
                $branch->cond,
                fn(): int => $this->block($branch->stmts, $frame),
                fn(): int => $this->otherwise($statement, $number + 1, $frame),
                $frame
            );
        }
        return $statement->else === null ? self::NORMAL : $this->block($statement->else->stmts, $frame);
    }

    /**
     * Follows both sides of a condition and joins what they have changed.
     *
     * @param callable(): int $then
     * @param callable(): int $else
     */
    private function condition(Expr $condition, callable $then, callable $else, Frame $frame): int
    {
        $this->expression($condition, $frame);
        $known = $this->core->knownAnswer($condition) ?? $this->comparedConstants($condition, $frame);
        if ($known !== null) {
            return $known ? $then() : $else();
        }
        $changes = [];
        $status = [];
        foreach ([true, false] as $number => $truth) {
            $this->store->begin();
            $this->narrow($condition, $truth, $frame);
            $status[$number] = $truth ? $then() : $else();
            $changes[$number] = $this->store->end();
        }
        foreach ([0, 1] as $number) {
            if ($status[$number] === self::LEFT_LOOP && $status[1 - $number] === self::NORMAL) {
                // The rest of the loop runs only for the other side, so its checks still hold.
                $changes[$number] += $changes[1 - $number];
            }
        }
        $live = array_filter($changes, static fn(int $n): bool => $status[$n] !== self::ENDED, ARRAY_FILTER_USE_KEY);
        if ($live === []) {
            return self::ENDED;
        }
        $this->store->merge(array_values($live));
        return min($status);
    }

    private function comparedConstants(Expr $condition, Frame $frame): ?bool
    {
        if ($condition instanceof Expr\BinaryOp\Equal || $condition instanceof Expr\BinaryOp\Identical) {
            return $this->isSameConstant($condition->left, $condition->right, $frame);
        }
        if ($condition instanceof Expr\BinaryOp\NotEqual || $condition instanceof Expr\BinaryOp\NotIdentical) {
            $isSame = $this->isSameConstant($condition->left, $condition->right, $frame);
            return $isSame === null ? null : !$isSame;
        }
        return null;
    }

    /**
     * Compares an argument such as MYPLUGIN_FORMAT_LINK with such a constant. Null when it cannot be known.
     */
    private function isSameConstant(Expr $left, Expr $right, Frame $frame): ?bool
    {
        if (!$left instanceof Expr\Variable || !$right instanceof Expr\ConstFetch) {
            return null;
        }
        $value = $this->expression($left, $frame);
        $given = $value->constant();
        $name = $right->name->getLast();
        $isName = static fn(string $text): bool => preg_match('/^[A-Z][A-Z0-9]*_[A-Z0-9_]+$/', $text) === 1;
        if ($value->states !== [] || !is_string($given) || !$isName($given) || !$isName($name)) {
            return null;
        }
        return $given === $name;
    }

    private function loop(callable $body): void
    {
        // Each round of a loop runs the loops inside of it again, also in called functions.
        $rounds = $this->loops >= self::MAX_LOOPS ? 1 : 2;
        $this->loops++;
        for ($round = 0; $round < $rounds; $round++) {
            $this->store->begin();
            $body();
            $this->store->merge([$this->store->end(), []]);
        }
        $this->loops--;
    }

    private function each(Stmt\Foreach_ $statement, Frame $frame): int
    {
        $list = $this->expression($statement->expr, $frame);
        [$key, $element] = $this->elements($list);
        $this->loop(function () use ($statement, $frame, $key, $element): void {
            if ($statement->keyVar !== null) {
                $this->assign($statement->keyVar, $key, $frame);
            }
            $this->assign($statement->valueVar, $element, $frame);
            $this->block($statement->stmts, $frame);
        });
        return self::NORMAL;
    }

    /**
     * @return array{Value, Value} Key and element of a list.
     */
    public function elements(Value $list): array
    {
        $parts = array_values($list->fields);
        if ($list->items !== null) {
            $parts[] = $list->items;
        }
        if ($list->states !== [] && $parts === []) {
            $key = new Value();
            $key->states = $list->states;
            return [$key, $key];
        }
        $key = Value::safe();
        $keys = array_keys($list->fields);
        if ($list->items === null && count($keys) <= 12) {
            $key->constants = $keys;
        }
        return [$key, Value::join(...$parts)];
    }

    private function choose(Stmt\Switch_ $statement, Frame $frame): int
    {
        $this->expression($statement->cond, $frame);
        $branches = [];
        $default = false;
        $ended = true;
        foreach ($statement->cases as $number => $case) {
            $default = $default || $case->cond === null;
            if ($case->stmts === []) {
                continue;
            }
            $this->store->begin();
            if ($case->cond !== null && $this->isSameConstant($statement->cond, $case->cond, $frame) === false) {
                $this->store->end();
                continue;
            }
            if ($case->cond !== null) {
                $this->narrow(new Expr\BinaryOp\Identical($statement->cond, $case->cond), true, $frame);
            }
            $status = self::NORMAL;
            foreach (array_slice($statement->cases, $number) as $next) {
                $status = $this->block($next->stmts, $frame);
                if ($status !== self::NORMAL) {
                    break;
                }
            }
            $changes = $this->store->end();
            if ($status !== self::ENDED) {
                $ended = false;
                $branches[] = $changes;
            }
        }
        if (!$default) {
            $branches[] = [];
        }
        if ($branches === []) {
            return self::ENDED;
        }
        $this->store->merge($branches);
        return $ended && $default ? self::ENDED : self::NORMAL;
    }

    private function attempt(Stmt\TryCatch $statement, Frame $frame): int
    {
        $this->store->begin();
        $status = $this->block($statement->stmts, $frame);
        $tried = $this->store->end();
        $branches = $status === self::ENDED ? [] : [$tried];
        $result = $status;
        foreach ($statement->catches as $catch) {
            $this->store->begin();
            $this->store->merge([$tried, []]);
            if ($catch->var !== null && is_string($catch->var->name)) {
                $this->store->write($frame->variables, $catch->var->name, Value::unknown());
            }
            $caught = $this->block($catch->stmts, $frame);
            $changes = $this->store->end();
            if ($caught !== self::ENDED) {
                $branches[] = $changes;
            }
            $result = min($result, $caught);
        }
        if ($branches !== []) {
            $this->store->merge($branches);
        }
        if ($statement->finally !== null) {
            $result = max($result, $this->block($statement->finally->stmts, $frame));
        }
        return $result;
    }

    /**
     * Uses what a condition says about a value.
     */
    private function narrow(Expr $condition, bool $truth, Frame $frame): void
    {
        if ($condition instanceof Expr\BooleanNot) {
            $this->narrow($condition->expr, !$truth, $frame);
        } elseif ($condition instanceof Expr\BinaryOp\BooleanAnd && $truth) {
            $this->narrow($condition->left, true, $frame);
            $this->narrow($condition->right, true, $frame);
        } elseif ($condition instanceof Expr\BinaryOp\BooleanAnd) {
            // "if ($x && !preg_match(..., $x))" is false when $x is empty or when it matches. Both are harmless.
            $name = self::filled($condition->left);
            if ($name !== null && self::isPatternOf($condition->right, $name)) {
                $this->narrow($condition->right, false, $frame);
            }
        } elseif ($condition instanceof Expr\BinaryOp\BooleanOr && !$truth) {
            $this->narrow($condition->left, false, $frame);
            $this->narrow($condition->right, false, $frame);
        } elseif ($condition instanceof Expr\BinaryOp\Identical || $condition instanceof Expr\BinaryOp\Equal) {
            if ($truth) {
                $this->equal($condition->left, $condition->right, $frame);
                $this->equal($condition->right, $condition->left, $frame);
                $call = $condition->left;
                if ($condition->right instanceof Node\Scalar\Int_ && $condition->right->value === 1) {
                    // if (preg_match(...) === 1)
                    $this->narrow($call, true, $frame);
                }
                $isStart = $condition->right instanceof Node\Scalar\Int_ && $condition->right->value === 0;
                if ($isStart && $call instanceof Expr\FuncCall && $call->name instanceof Node\Name) {
                    $function = $call->name->toLowerString();
                    if (in_array($function, ['strpos', 'stripos'], true) && $condition instanceof Expr\BinaryOp\Identical) {
                        $this->checkedBy($call, $function, $frame);
                    }
                }
            } elseif ($condition->left instanceof Expr\FuncCall) {
                // if (preg_match(...) === 0) or === false.
                $this->narrow($condition->left, true, $frame);
            }
        } elseif ($condition instanceof Expr\BinaryOp\NotIdentical || $condition instanceof Expr\BinaryOp\NotEqual) {
            if (!$truth) {
                $this->equal($condition->left, $condition->right, $frame);
                $this->equal($condition->right, $condition->left, $frame);
            }
        } elseif ($condition instanceof Expr\Isset_ && $truth) {
            foreach ($condition->vars as $variable) {
                if ($variable instanceof Expr\ArrayDimFetch && $variable->dim !== null) {
                    $this->knownKey($variable->dim, $this->expression($variable->var, $frame), $frame);
                }
            }
        } elseif ($condition instanceof Expr\FuncCall && $condition->name instanceof Node\Name && $truth) {
            if (in_array($condition->name->toLowerString(), ['strpos', 'stripos'], true)) {
                // Only strpos($url, 'http') === 0 says something about the beginning.
                return;
            }
            $this->checkedBy($condition, $condition->name->toLowerString(), $frame);
        } elseif ($condition instanceof Expr\StaticCall || $condition instanceof Expr\MethodCall) {
            if ($truth) {
                $this->checkedByOwn($condition, $frame);
            }
        }
    }

    /**
     * A method of the plugin that returns whether a text matches a strict pattern: self::valid_host($host).
     */
    private function checkedByOwn(Expr\StaticCall|Expr\MethodCall $condition, Frame $frame): void
    {
        if ($condition->isFirstClassCallable() || count($condition->getArgs()) !== 1) {
            return;
        }
        $unit = $this->calls->describe($frame->unit, $condition)->target;
        $name = $unit?->params()[0]->var ?? null;
        $only = $unit === null ? [] : $unit->statements;
        $last = end($only);
        if (!$last instanceof Stmt\Return_ || $last->expr === null || !$name instanceof Expr\Variable) {
            return;
        }
        $parts = [$last->expr];
        while ($parts !== []) {
            $part = array_pop($parts);
            if ($part instanceof Expr\BinaryOp\BooleanAnd) {
                array_push($parts, $part->left, $part->right);
                continue;
            }
            if ($part instanceof Expr\BinaryOp\Identical || $part instanceof Expr\BinaryOp\Equal) {
                $part = $part->left;
            }
            $part = $part instanceof Expr\Cast\Bool_ ? $part->expr : $part;
            $isMatch = $part instanceof Expr\FuncCall && $part->name instanceof Node\Name
                && $part->name->toLowerString() === 'preg_match' && count($part->args) >= 2;
            $subject = $isMatch ? $part->getArgs()[1]->value : null;
            $pattern = $isMatch ? $this->code->constant($part->getArgs()[0]->value, $unit->class) : null;
            if (
                $subject instanceof Expr\Variable && $subject->name === $name->name && is_string($pattern)
                && self::isStrict($pattern)
            ) {
                $this->harmless($condition->getArgs()[0]->value, $frame);
                return;
            }
        }
    }

    /**
     * Name of the variable that a condition asks to be filled.
     */
    private static function filled(Expr $condition): ?string
    {
        if ($condition instanceof Expr\BooleanNot && $condition->expr instanceof Expr\Empty_) {
            $condition = $condition->expr->expr;
        }
        return $condition instanceof Expr\Variable && is_string($condition->name) ? $condition->name : null;
    }

    private static function isPatternOf(Expr $condition, string $variable): bool
    {
        $call = $condition instanceof Expr\BooleanNot ? $condition->expr : null;
        if (!$call instanceof Expr\FuncCall || !$call->name instanceof Node\Name) {
            return false;
        }
        $subject = $call->args[1] ?? null;
        return $call->name->toLowerString() === 'preg_match' && $subject instanceof Node\Arg
            && $subject->value instanceof Expr\Variable && $subject->value->name === $variable;
    }

    private function checkedBy(Expr\FuncCall $call, string $function, Frame $frame): void
    {
        $arguments = array_map(static fn(Node $a): ?Expr => $a instanceof Node\Arg ? $a->value : null, $call->args);
        $first = $arguments[0] ?? null;
        $second = $arguments[1] ?? null;
        // in_array(strtolower($order), ['asc', 'desc']) says the same about $order.
        $isCase = $function === 'in_array' && $first instanceof Expr\FuncCall && $first->name instanceof Node\Name
            && in_array($first->name->toLowerString(), ['strtolower', 'strtoupper', 'trim'], true);
        if ($isCase && !$first->isFirstClassCallable()) {
            $first = $first->getArgs()[0]->value ?? null;
        }
        if ($first === null) {
            return;
        }
        if (
            in_array($function, ['is_numeric', 'is_int', 'is_number', 'ctype_digit', 'ctype_alnum', 'ctype_alpha',
            'ctype_xdigit', 'is_bool', 'is_float'], true)
        ) {
            $this->harmless($first, $frame);
        } elseif (in_array($function, ['in_array', 'array_key_exists'], true) && $second !== null) {
            $list = $this->expression($second, $frame);
            if ($function === 'in_array' ? $list->flatStates() === [] : true) {
                $this->knownKey($first, $list, $frame);
            }
        } elseif ($function === 'preg_match' && $second !== null) {
            $pattern = $this->expression($first, $frame)->constant();
            if (is_string($pattern) && self::isStrict($pattern)) {
                $this->harmless($second, $frame);
            }
        } elseif (in_array($function, ['str_starts_with', 'strpos', 'stripos'], true) && $second !== null) {
            $start = $this->expression($second, $frame)->constant();
            if (is_string($start) && preg_match('~^(https?|/)~i', $start)) {
                $value = clone $this->expression($first, $frame);
                $value->states = array_map(static fn(Origin $o): Origin => $o->anchored(), $value->states);
                $this->setIfVariable($first, $value, $frame);
            }
        }
    }

    /**
     * Whether a pattern covers the whole text and lets no special characters pass.
     */
    public static function isStrict(string $pattern): bool
    {
        if (!preg_match('/^(.)(?:\^|\\\\A)(.*)(?:\$|\\\\z)\1[a-zA-Z]*$/sD', $pattern, $match)) {
            return false;
        }
        $body = str_replace(['\\.', '\\/', '\\-'], '', $match[2]);
        $depth = 0;
        foreach (str_split(preg_replace('/\\\\.|\[[^\]]*\]/', '', $body) ?? '') as $char) {
            $depth += $char === '(' ? 1 : ($char === ')' ? -1 : 0);
            if ($char === '|' && $depth === 0) {
                return false;
            }
        }
        // A point in square brackets is only a point.
        $plain = static fn(array $m): string => strtr($m[0], ['.' => '']);
        $body = (string) preg_replace_callback('/\[[^\]]*\]/', $plain, $body);
        return !preg_match('/[<>"\'&]|\[\^|\\\\[DWS]|\./', $body);
    }

    private function equal(Expr $target, Expr $other, Frame $frame): void
    {
        // @$mode == 'HTML'
        $target = $target instanceof Expr\ErrorSuppress ? $target->expr : $target;
        $value = $this->expression($other, $frame);
        if ($value->constants !== [] && $value->states === []) {
            $this->setIfVariable($target, $value, $frame);
        }
    }

    private function knownKey(Expr $target, Value $list, Frame $frame): void
    {
        if ($list->states === [] && !($list->table !== null)) {
            $this->harmless($target, $frame);
        } elseif (array_keys($list->states) === [Value::UNKNOWN]) {
            // Nothing says where the list comes from, but its keys are rarely texts of a request.
            $value = clone $this->expression($target, $frame);
            $value->states = array_map(static fn(Origin $o): Origin => $o->doubtful(), $value->states);
            $this->setIfVariable($target, $value, $frame);
        }
    }

    private function harmless(Expr $target, Frame $frame): void
    {
        $this->setIfVariable($target, Value::safe(), $frame);
    }

    private function setIfVariable(Expr $target, Value $value, Frame $frame): void
    {
        $base = $target;
        while ($base instanceof Expr\ArrayDimFetch || $base instanceof Expr\PropertyFetch) {
            $base = $base->var;
        }
        if ($base instanceof Expr\Variable && $this->expression($target, $frame)->states !== []) {
            $this->assign($target, $value, $frame);
        }
    }

    public function assign(Expr $target, Value $value, Frame $frame): void
    {
        if ($target instanceof Expr\Variable) {
            if (is_string($target->name)) {
                $this->store->write($frame->variables, $target->name, $value->copied());
            }
        } elseif ($target instanceof Expr\PropertyFetch || $target instanceof Expr\NullsafePropertyFetch) {
            $holder = $this->expression($target->var, $frame);
            $name = $this->fieldName($target->name, $frame);
            if ($name !== null) {
                if (!$holder->shared) {
                    $holder = clone $holder;
                    $holder->shared = true;
                    $this->assign($target->var, $holder, $frame);
                }
                $this->store->write($holder, $name, $value->copied());
                $this->core->propertySet($frame, $holder, $name, $value, $target->getStartLine());
            }
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->store->write($this->statics, $this->staticName($target, $frame), $value->copied());
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->assignEntry($target, $value, $frame);
        } elseif ($target instanceof Expr\List_ || $target instanceof Expr\Array_) {
            foreach ($target->items as $position => $item) {
                if ($item !== null) {
                    $key = $item->key === null ? Value::safe($position) : $this->expression($item->key, $frame);
                    $this->assign($item->value, $this->read($value, $key, $frame, ''), $frame);
                }
            }
        }
    }

    private function assignEntry(Expr\ArrayDimFetch $target, Value $value, Frame $frame): void
    {
        $list = $target->var instanceof Expr\Variable && is_string($target->var->name)
            && !isset($frame->variables->fields[$target->var->name])
            ? Value::safe() : $this->expression($target->var, $frame);
        $key = $target->dim === null ? null : $this->expression($target->dim, $frame);
        $new = clone $list;
        $new->constants = [];
        $constant = $key?->constant();
        if ($constant !== null) {
            $new->fields[$constant] = $value;
        } elseif ($key !== null && $key->constants !== []) {
            foreach ($key->constants as $possible) {
                $new->fields[$possible] = Value::join($new->fields[$possible] ?? null, $value);
            }
        } else {
            $new->items = Value::join($new->items, $value);
        }
        if ($list->shared) {
            $list->fields = $new->fields;
            $list->items = $new->items;
            return;
        }
        $this->assign($target->var, $new, $frame);
    }

    private function fieldName(Node $name, Frame $frame): ?string
    {
        if ($name instanceof Node\Identifier) {
            return $name->toString();
        }
        $value = $name instanceof Expr ? $this->expression($name, $frame)->constant() : null;
        return $value === null ? null : (string) $value;
    }

    private function staticName(Expr\StaticPropertyFetch $node, Frame $frame): string
    {
        $class = $node->class instanceof Node\Name ? $this->calls->className($frame->unit, $node->class) : '?';
        return $class . '::' . ($node->name instanceof Node\VarLikeIdentifier ? $node->name->toString() : '?');
    }

    /**
     * Reads an entry of an array or a property of an object.
     *
     * @param string $holder Name of the variable, which tells what an unknown object may be.
     */
    public function read(Value $value, Value $key, Frame $frame, string $holder, int $line = 0): Value
    {
        if ($key->constants === []) {
            if ($value->fields === [] && $value->items === null) {
                $result = new Value();
                $result->states = $value->states;
                return $result;
            }
            return Value::join($value->items, ...array_values($value->fields));
        }
        $found = [];
        foreach ($key->constants as $name) {
            $found[] = $value->fields[$name] ?? $value->items
                ?? $this->missing($value, (string) $name, $frame, $holder, $line);
        }
        return Value::join(...$found);
    }

    private function missing(Value $value, string $name, Frame $frame, string $holder, int $line): Value
    {
        if ($value->table !== null) {
            return $this->world->column($value->table, $name, $frame->file(), $line);
        }
        $info = $this->code->classInfo($value->class);
        if ($info !== null) {
            for ($step = 0; $info !== null && $step < 10; $step++) {
                if (isset($info->harmlessProperties[$name])) {
                    return Value::safe();
                }
                if (isset($info->propertyDefaults[$name])) {
                    $default = $this->constantExpression($info->propertyDefaults[$name], $frame->unit);
                    return $value->isUnknown() ? Value::unknown() : $default;
                }
                if (isset($info->propertyTypes[$name])) {
                    return $this->typed(Value::unknown(), new Node\Name($info->propertyTypes[$name]));
                }
                $info = $this->code->classInfo($info->parent);
            }
            return Value::unknown();
        }
        $known = $this->world->knownObject($value, $holder, $name, $frame->file(), $line);
        if ($known !== null) {
            return $known;
        }
        if (preg_match('/^(id|\w+id)$/', $name) && !in_array($name, ['uuid', 'guid', 'externalid', 'clientid'], true)) {
            return $value->isUnknown() ? Value::unknown() : Value::safe();
        }
        if ($value->states !== []) {
            $result = new Value();
            $result->states = $value->states;
            return $result;
        }
        return $value->class === null ? Value::safe() : Value::unknown();
    }

    /**
     * Value of a default or a class constant.
     */
    public function constantExpression(Expr $expr, Unit $unit): Value
    {
        return $this->expression($expr, new Frame($unit, Value::object(), 0));
    }

    /**
     * Runs a closure with the given arguments.
     *
     * @param Value[] $arguments
     */
    public function callClosure(Value $closure, array $arguments, Frame $frame): Value
    {
        $node = $closure->closure;
        if ($node === null || $closure->closureFrame === null || $frame->depth > self::MAX_DEPTH) {
            return Value::unknown();
        }
        $variables = Value::object();
        $variables->fields = $closure->closureFrame->fields;
        foreach ($node->params as $position => $param) {
            if ($param->var instanceof Expr\Variable && is_string($param->var->name)) {
                $argument = $arguments[$position] ?? Value::unknown();
                $variables->fields[$param->var->name] = $this->typed($argument, $param->type);
            }
        }
        $inner = new Frame($closure->closureUnit ?? $frame->unit, $variables, $frame->depth + 1);
        $inner->html = $frame->html;
        if ($node instanceof Expr\ArrowFunction) {
            return $this->typed($this->expression($node->expr, $inner), $node->returnType);
        }
        $this->block($node->stmts, $inner);
        foreach ($node->uses as $use) {
            if ($use->byRef && is_string($use->var->name) && isset($variables->fields[$use->var->name])) {
                $this->store->write(
                    $closure->closureFrame,
                    $use->var->name,
                    Value::join($closure->closureFrame->fields[$use->var->name] ?? null, $variables->fields[$use->var->name])
                );
            }
        }
        $result = $inner->returned === [] ? Value::safe() : Value::join(...$inner->returned);
        return $this->typed($result, $node->returnType);
    }

    public function expression(Expr $expr, Frame $frame): Value
    {
        switch (true) {
            case $expr instanceof Node\Scalar\String_:
            case $expr instanceof Node\Scalar\Int_:
                return Value::safe($expr->value);
            case $expr instanceof Node\Scalar\InterpolatedString:
                $parts = [];
                foreach ($expr->parts as $part) {
                    $parts[] = $part instanceof Expr ? $this->expression($part, $frame) : $part->value;
                }
                return HtmlBuilder::join($parts, $frame->file(), $expr->getStartLine());
            case $expr instanceof Expr\Variable:
                return $this->variable($expr, $frame);
            case $expr instanceof Expr\PropertyFetch:
            case $expr instanceof Expr\NullsafePropertyFetch:
                $name = $this->fieldName($expr->name, $frame);
                $holder = $expr->var instanceof Expr\Variable && is_string($expr->var->name) ? $expr->var->name : '';
                $object = $this->expression($expr->var, $frame);
                return $this->read(
                    $object,
                    $name === null ? Value::safe() : Value::safe($name),
                    $frame,
                    $holder,
                    $expr->getStartLine()
                );
            case $expr instanceof Expr\ArrayDimFetch:
                $list = $this->expression($expr->var, $frame);
                $key = $expr->dim === null ? Value::safe() : $this->expression($expr->dim, $frame);
                return $this->read($list, $key, $frame, '', $expr->getStartLine());
            case $expr instanceof Expr\StaticPropertyFetch:
                return $this->staticProperty($expr, $frame);
            case $expr instanceof Expr\Assign:
            case $expr instanceof Expr\AssignRef:
                $value = $this->expression($expr->expr, $frame);
                $this->assign($expr->var, $value, $frame);
                return $value;
            case $expr instanceof Expr\AssignOp:
                return $this->assignOperation($expr, $frame);
            case $expr instanceof Expr\Array_:
                return $this->arrayLiteral($expr, $frame);
            case $expr instanceof Expr\Ternary:
                return $this->ternary($expr, $frame);
            case $expr instanceof Expr\BinaryOp\Coalesce:
                return Value::join($this->expression($expr->left, $frame), $this->expression($expr->right, $frame));
            case $expr instanceof Expr\BinaryOp\Concat:
                $parts = [];
                $this->flatten($expr, $frame, $parts);
                return HtmlBuilder::join($parts, $frame->file(), $expr->getStartLine());
            case $expr instanceof Expr\BinaryOp\BooleanAnd:
            case $expr instanceof Expr\BinaryOp\BooleanOr:
                $this->expression($expr->left, $frame);
                $this->store->begin();
                $this->narrow($expr->left, $expr instanceof Expr\BinaryOp\BooleanAnd, $frame);
                $this->expression($expr->right, $frame);
                $changes = $this->store->end();
                $this->store->merge([$changes, []]);
                return Value::safe();
            case $expr instanceof Expr\BinaryOp:
                $left = $this->expression($expr->left, $frame);
                $right = $this->expression($expr->right, $frame);
                return $expr instanceof Expr\BinaryOp\Plus && ($left->isStructure() || $right->isStructure())
                    ? Value::join($left, $right) : Value::safe();
            case $expr instanceof Expr\BooleanNot:
                $this->expression($expr->expr, $frame);
                return Value::safe();
            case $expr instanceof Expr\Cast:
                return $this->cast($expr, $frame);
            case $expr instanceof Expr\Closure:
            case $expr instanceof Expr\ArrowFunction:
                $value = Value::object('closure');
                $value->closure = $expr;
                $value->closureUnit = $frame->unit;
                $value->closureFrame = $frame->variables;
                $value->states = [];
                return $value;
            case $expr instanceof Expr\CallLike:
                return $this->call($expr, $frame);
            case $expr instanceof Expr\Match_:
                return $this->matched($expr, $frame);
            case $expr instanceof Expr\ConstFetch:
                return $this->namedConstant($expr);
            case $expr instanceof Expr\ClassConstFetch:
                return $this->classConstant($expr, $frame);
            case $expr instanceof Expr\Clone_:
                $value = clone $this->expression($expr->expr, $frame);
                return $value;
            case $expr instanceof Expr\Print_:
                $this->core->echoed($this->expression($expr->expr, $frame), $frame, $expr->getStartLine());
                return Value::safe();
            case $expr instanceof Expr\ErrorSuppress:
            case $expr instanceof Expr\Throw_:
            case $expr instanceof Expr\YieldFrom:
                return $this->expression($expr->expr, $frame);
            case $expr instanceof Expr\Yield_:
                if ($expr->value !== null) {
                    $frame->returned[] = Functions::listOf($this->expression($expr->value, $frame));
                }
                return Value::unknown();
            case $expr instanceof Expr\Exit_:
                if ($expr->expr !== null) {
                    $this->core->echoed($this->expression($expr->expr, $frame), $frame, $expr->getStartLine());
                }
                return Value::safe();
            case $expr instanceof Expr\Include_:
                return Value::unknown();
            default:
                return Value::safe();
        }
    }

    private function variable(Expr\Variable $expr, Frame $frame): Value
    {
        if (!is_string($expr->name)) {
            return Value::unknown();
        }
        return $frame->variables->fields[$expr->name]
            ?? $this->world->global($expr->name, $frame->file(), $expr->getStartLine());
    }

    private function staticProperty(Expr\StaticPropertyFetch $expr, Frame $frame): Value
    {
        $known = $this->statics->fields[$this->staticName($expr, $frame)] ?? null;
        if ($known !== null) {
            return $known;
        }
        $class = $expr->class instanceof Node\Name ? $this->calls->className($frame->unit, $expr->class) : null;
        $info = $this->code->classInfo($class);
        $name = $expr->name instanceof Node\VarLikeIdentifier ? $expr->name->toString() : '';
        if ($info !== null && isset($info->propertyDefaults[$name])) {
            return $this->constantExpression($info->propertyDefaults[$name], $frame->unit);
        }
        return Value::unknown();
    }

    private function assignOperation(Expr\AssignOp $expr, Frame $frame): Value
    {
        $new = $this->expression($expr->expr, $frame);
        if ($expr instanceof Expr\AssignOp\Concat) {
            $old = $this->expression($expr->var, $frame);
            $new = $old->states === [] && $old->constants === [] && $new->constants === []
                ? $new : HtmlBuilder::join([$old, $new], $frame->file(), $expr->getStartLine());
        } elseif ($expr instanceof Expr\AssignOp\Coalesce || $expr instanceof Expr\AssignOp\Plus) {
            $new = Value::join($this->expression($expr->var, $frame), $new);
        } else {
            $new = Value::safe();
        }
        $this->assign($expr->var, $new, $frame);
        return $new;
    }

    private function arrayLiteral(Expr\Array_ $expr, Frame $frame): Value
    {
        $result = new Value();
        foreach ($expr->items as $item) {
            $value = $this->expression($item->value, $frame);
            if ($item->unpack) {
                foreach ($value->fields as $key => $field) {
                    if (is_int($key)) {
                        $result->fields[] = $field;
                    } else {
                        $result->fields[$key] = $field;
                    }
                }
                $result->states += $value->states;
                if ($value->items !== null) {
                    $result->items = Value::join($result->items, $value->items);
                }
                continue;
            }
            if ($item->key === null) {
                $result->fields[] = $value;
                continue;
            }
            $key = $this->expression($item->key, $frame);
            if ($key->constant() !== null) {
                $result->fields[$key->constant()] = $value;
            } else {
                $result->items = Value::join($result->items, $value);
            }
        }
        return $result;
    }

    private function ternary(Expr\Ternary $expr, Frame $frame): Value
    {
        $condition = $this->expression($expr->cond, $frame);
        $known = $this->core->knownAnswer($expr->cond);
        if ($known !== null) {
            return $known ? ($expr->if === null ? $condition : $this->expression($expr->if, $frame))
                : $this->expression($expr->else, $frame);
        }
        $this->store->begin();
        $this->narrow($expr->cond, true, $frame);
        $then = $expr->if === null ? $condition : $this->expression($expr->if, $frame);
        $first = $this->store->end();
        $this->store->begin();
        $this->narrow($expr->cond, false, $frame);
        $else = $this->expression($expr->else, $frame);
        $this->store->merge([$first, $this->store->end()]);
        // "$isfine ? $text : s($text)": somebody has thought about the text that is not escaped.
        if ($expr->if !== null && self::isEscapeOf($expr->else, $expr->if)) {
            $then = $then->doubtful();
        } elseif ($expr->if !== null && self::isEscapeOf($expr->if, $expr->else)) {
            $else = $else->doubtful();
        }
        return Value::join($then, $else);
    }

    private static function isEscapeOf(Expr $escaped, Expr $text): bool
    {
        return $escaped instanceof Expr\FuncCall && $escaped->name instanceof Node\Name && $text instanceof Expr\Variable
            && in_array($escaped->name->toLowerString(), ['s', 'format_string', 'format_text', 'htmlspecialchars'], true)
            && ($escaped->args[0] ?? null) instanceof Node\Arg && $escaped->args[0]->value instanceof Expr\Variable
            && $escaped->args[0]->value->name === $text->name;
    }

    /**
     * @param array<int, string|Value> $parts
     */
    private function flatten(Expr $expr, Frame $frame, array &$parts): void
    {
        if ($expr instanceof Expr\BinaryOp\Concat) {
            $this->flatten($expr->left, $frame, $parts);
            $this->flatten($expr->right, $frame, $parts);
        } elseif ($expr instanceof Node\Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                $parts[] = $part instanceof Expr ? $this->expression($part, $frame) : $part->value;
            }
        } else {
            $value = $this->expression($expr, $frame);
            $constant = $value->constant();
            $parts[] = $constant !== null && $value->states === [] ? (string) $constant : $value;
        }
    }

    private function cast(Expr\Cast $expr, Frame $frame): Value
    {
        $value = $this->expression($expr->expr, $frame);
        if ($expr instanceof Expr\Cast\Object_) {
            $value = clone $value;
            $value->shared = true;
            return $value;
        }
        if ($expr instanceof Expr\Cast\Array_) {
            $value = clone $value;
            $value->shared = false;
            $value->class = null;
            return $value;
        }
        if ($expr instanceof Expr\Cast\String_) {
            return $value;
        }
        return Value::safe($value->constant());
    }

    private function matched(Expr\Match_ $expr, Frame $frame): Value
    {
        $this->expression($expr->cond, $frame);
        $values = [];
        $branches = [];
        foreach ($expr->arms as $arm) {
            $this->store->begin();
            foreach ($arm->conds ?? [] as $condition) {
                $this->expression($condition, $frame);
            }
            if (count($arm->conds ?? []) === 1) {
                $this->narrow(new Expr\BinaryOp\Identical($expr->cond, $arm->conds[0]), true, $frame);
            }
            $value = $this->expression($arm->body, $frame);
            $changes = $this->store->end();
            if (!$arm->body instanceof Expr\Throw_) {
                $values[] = $value;
                $branches[] = $changes;
            }
        }
        if ($branches !== []) {
            $this->store->merge($branches);
        }
        return Value::join(...$values);
    }

    private function namedConstant(Expr\ConstFetch $expr): Value
    {
        $name = $expr->name->getLast();
        return Value::safe(in_array(strtolower($name), ['true', 'false', 'null'], true) ? strtolower($name) : $name);
    }

    private function classConstant(Expr\ClassConstFetch $expr, Frame $frame): Value
    {
        $class = $expr->class instanceof Node\Name ? $this->calls->className($frame->unit, $expr->class) : null;
        $name = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
        if ($name === 'class') {
            return $class === null ? Value::safe() : Value::safe($class);
        }
        for ($step = 0; $class !== null && $step < 10; $step++) {
            $info = $this->code->classInfo($class);
            if (isset($info?->constants[$name])) {
                $unit = new Unit('constant', $info->file, [], null, $info);
                return $this->constantExpression($info->constants[$name], $unit);
            }
            $class = $info?->parent;
        }
        return Value::safe();
    }

    /**
     * @return array<array-key, Value>
     */
    private function arguments(Expr\CallLike $expr, Frame $frame): array
    {
        $result = [];
        if ($expr->isFirstClassCallable()) {
            return $result;
        }
        foreach ($expr->getArgs() as $argument) {
            $value = $this->expression($argument->value, $frame);
            if ($argument->unpack) {
                $result = [...$result, ...array_values($value->fields)];
                if ($value->items !== null || $value->states !== []) {
                    $result[] = $value->items ?? $value;
                }
            } elseif ($argument->name !== null) {
                $result[$argument->name->toString()] = $value;
            } else {
                $result[] = $value;
            }
        }
        return $result;
    }

    private function call(Expr\CallLike $expr, Frame $frame): Value
    {
        $call = $this->calls->describe($frame->unit, $expr);
        $object = null;
        if ($expr instanceof Expr\MethodCall || $expr instanceof Expr\NullsafeMethodCall) {
            $object = $this->expression($expr->var, $frame);
            // $list[$name]->get(): the call would fail when the list had no such key.
            for ($part = $expr->var; $part instanceof Expr\ArrayDimFetch; $part = $part->var) {
                if ($part->dim !== null) {
                    $this->knownKey($part->dim, $this->expression($part->var, $frame), $frame);
                }
            }
        }
        $arguments = $this->arguments($expr, $frame);
        $target = $call->target;
        if ($object?->class !== null && $call->name !== '') {
            $target = $this->code->method($object->class, $call->name)
                ?? ($this->code->classInfo($object->class) !== null ? null : $target);
        }
        if ($expr instanceof Expr\New_) {
            return $this->create($expr, $call->class, $target, $arguments, $frame);
        }
        if ($call->name === '' && $expr instanceof Expr\FuncCall && $expr->name instanceof Expr) {
            return $this->callClosure($this->expression($expr->name, $frame), array_values($arguments), $frame);
        }
        $known = $this->core->call($call, $object, $arguments, $frame, $target !== null);
        if ($known !== null) {
            return $known;
        }
        if ($target !== null) {
            $self = $object;
            $isInstance = $target->node instanceof Stmt\ClassMethod && !$target->node->isStatic();
            if ($expr instanceof Expr\StaticCall && $isInstance) {
                $self = $frame->variables->fields['this'] ?? null;
            }
            $self ??= $target->class !== null && $target->node instanceof Stmt\ClassMethod && !$target->node->isStatic()
                ? $this->unknownObject($target->class->key()) : null;
            $result = $this->run($target, $arguments, $self, $frame->depth + 1, $frame->html);
            $frame->html = $frame->html && !$this->startsFile($target);
            return $result;
        }
        return $this->core->unknownCall($call, $object, $arguments, $frame);
    }

    /**
     * Whether a function sends the headers of a file, as csv_header() does.
     */
    private function startsFile(Unit $unit): bool
    {
        foreach ($unit->statements as $statement) {
            $call = $statement instanceof Stmt\Expression ? $statement->expr : null;
            $isHeader = $call instanceof Expr\FuncCall && $call->name instanceof Node\Name
                && $call->name->toLowerString() === 'header' && !$call->isFirstClassCallable();
            if ($isHeader && CoreCalls::isPage($call->getArgs()[0]->value ?? null) === false) {
                return true;
            }
        }
        return false;
    }

    public function unknownObject(string $class): Value
    {
        $object = Value::object($class);
        $object->states = Value::unknown()->states;
        return $object;
    }

    /**
     * @param array<array-key, Value> $arguments
     */
    private function create(Expr\New_ $expr, ?string $class, ?Unit $constructor, array $arguments, Frame $frame): Value
    {
        if ($class === null) {
            return Value::unknown();
        }
        $object = $this->core->create($class, $arguments, $expr->getStartLine(), $frame);
        if ($object !== null) {
            return $object;
        }
        $object = Value::object($class);
        if ($constructor !== null) {
            $this->run($constructor, $arguments, $object, $frame->depth + 1, $frame->html);
        }
        return $object;
    }
}
