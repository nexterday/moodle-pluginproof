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

namespace PluginProof\Rule;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Code\Call;
use PluginProof\Code\Unit;
use PluginProof\Entry\EntryPoint;
use PluginProof\Entry\KeyCheck;
use PluginProof\Entry\KeyedPlaces;
use PluginProof\Entry\Kind;

/**
 * Follows the parameters of a request to the rows they choose and the changes they start.
 */
final class Request
{
    private const DEPTH = 10;

    /** Parameters that only choose what is shown. */
    private const NAVIGATION = '/^(id|cmid|course|courseid|cm|context|contextid|\w*id|page|perpage|sort\w*|dir|tab|view|'
        . 'group|search|q|n|a|s|download|lang|section|returnurl)$/';

    private const READS = ['get_record', 'get_records', 'get_field', 'delete_records', 'set_field'];

    private const CHANGES = ['insert_record', 'insert_records', 'update_record', 'set_field', 'set_field_select',
        'delete_records', 'delete_records_select', 'delete_records_list', 'execute'];

    private const CORE_CHANGES = ['set_config', 'unset_config', 'role_assign', 'role_unassign', 'delete_course',
        'delete_user', 'groups_add_member', 'groups_remove_member', 'groups_delete_group', 'message_send',
        'email_to_user', 'grade_update', 'course_delete_module'];

    private const SCOPES = ['require_login' => 0, 'require_course_login' => 0, 'get_course' => 0,
        'get_course_and_cm_from_cmid' => 0, 'get_coursemodule_from_id' => 1, 'get_coursemodule_from_instance' => 1,
        'get_course_and_cm_from_instance' => 0];

    private const FILES = ['file_get_contents', 'file_put_contents', 'fopen', 'readfile', 'unlink', 'file', 'copy', 'rename',
        'send_file', 'mkdir', 'rmdir', 'remove_dir'];

    /** Type of a value that is a whole row of the database. */
    private const ROW = ':row';

    private Facts $facts;

    /** @var array<string, true> */
    private array $seen = [];

    /** @var array<string, true> Values of parameters for which the page has asked for the session key. */
    private array $checkedValues = [];

    /** @var string[] Parameters that are missing where the present code runs. */
    private array $absent = [];

    /** The page looks at the session key when a form is sent, and goes on with an own function for errors. */
    private bool $posted = false;

    /** @var array<string, bool> Whether a function asks for the session key. */
    private array $asks = [];

    /** @var array<int, Call> */
    private array $calls = [];

    private readonly NodeFinder $finder;
    private readonly KeyedPlaces $keyed;

    public function __construct(private readonly Analysis $analysis)
    {
        $this->finder = new NodeFinder();
        $this->keyed = new KeyedPlaces($analysis->code);
    }

    public function follow(EntryPoint $entry): Facts
    {
        $this->facts = new Facts();
        $this->seen = [];
        $this->checkedValues = [];
        $this->posted = false;
        $protected = $entry->kind->sesskeyByCore() || !$entry->kind->isRequest();
        foreach ($entry->units as $unit) {
            $known = [];
            if (in_array($entry->kind, [Kind::WebService, Kind::Fragment, Kind::Mobile, Kind::Inplace], true)) {
                foreach ($unit->params() as $param) {
                    if ($param->var instanceof Expr\Variable && is_string($param->var->name)) {
                        $known[$param->var->name] = $param->var->name . ':';
                    }
                }
            }
            $start = $entry->kind === Kind::Page && $this->onlyActs($unit) ? Facts::OPENED . ':' : '';
            $this->unit($unit, $known, $protected, $start, 0);
        }
        return $this->facts;
    }

    /**
     * A page that shows nothing: it reads what to do, does it and sends the person elsewhere.
     */
    private function onlyActs(Unit $unit): bool
    {
        $reads = false;
        $leaves = false;
        foreach ($this->analysis->calls->calls($unit) as $call) {
            if (in_array($call->name, ['header', 'render_from_template'], true) && $call->node instanceof Expr\MethodCall) {
                return false;
            }
            $reads = $reads || $call->isFunction('required_param', 'required_param_array');
            $leaves = $leaves || $call->isFunction('redirect');
        }
        return $reads && $leaves;
    }

    /**
     * @param array<string, string> $known Request parameter and its type by the variable that holds it.
     * @param string $condition The parameter that decided that this code runs.
     */
    private function unit(Unit $unit, array $known, bool $protected, string $condition, int $depth): bool
    {
        $key = $unit->id . '|' . implode(',', array_keys($known)) . '|' . ($protected ? 1 : 0) . '|' . $condition;
        if (isset($this->seen[$key]) || $depth > self::DEPTH) {
            return $protected;
        }
        $this->seen[$key] = true;
        $this->facts->units[$unit->id] = $unit;
        $this->block($unit->statements, $unit, $known, $protected, $condition, $depth);
        return $protected;
    }

    /**
     * @param Node[] $statements
     * @param array<string, string> $known
     */
    private function block(
        array $statements,
        Unit $unit,
        array &$known,
        bool &$protected,
        string $condition,
        int $depth
    ): void {
        foreach ($statements as $statement) {
            if ($statement instanceof Stmt\If_) {
                $this->branch($statement, $unit, $known, $protected, $condition, $depth);
                $condition = $this->askedBefore($statement, $unit, $known) ?? $condition;
            } elseif ($statement instanceof Stmt\Switch_) {
                $this->expression($statement->cond, $unit, $known, $protected, $condition, $depth);
                $chosen = $this->decides($statement->cond, $unit, $known) ?: $condition;
                foreach ($statement->cases as $case) {
                    $inner = $protected || ($case->cond !== null && $this->wasChecked($chosen, $case->cond));
                    $this->block($case->stmts, $unit, $known, $inner, $chosen, $depth);
                }
            } elseif ($statement instanceof Stmt\TryCatch) {
                $this->block($statement->stmts, $unit, $known, $protected, $condition, $depth);
                foreach ($statement->catches as $catch) {
                    $this->block($catch->stmts, $unit, $known, $protected, $condition, $depth);
                }
            } elseif (
                $statement instanceof Stmt\Foreach_ || $statement instanceof Stmt\For_
                || $statement instanceof Stmt\While_ || $statement instanceof Stmt\Do_
            ) {
                foreach ($statement->getSubNodeNames() as $name) {
                    $part = $statement->{$name};
                    if ($name !== 'stmts') {
                        foreach (is_array($part) ? $part : [$part] as $expr) {
                            if ($expr instanceof Expr) {
                                $this->expression($expr, $unit, $known, $protected, $condition, $depth);
                            }
                        }
                    }
                }
                if ($statement instanceof Stmt\Foreach_ && $statement->valueVar instanceof Expr\Variable) {
                    $from = $this->parameter($statement->expr, $unit, $known);
                    if ($from !== null && is_string($statement->valueVar->name)) {
                        $known[$statement->valueVar->name] = $from;
                    }
                }
                $this->block($statement->stmts, $unit, $known, $protected, $condition, $depth);
            } elseif ($statement instanceof Stmt\Block) {
                $this->block($statement->stmts, $unit, $known, $protected, $condition, $depth);
            } else {
                $this->expression($statement, $unit, $known, $protected, $condition, $depth);
            }
        }
    }

    /**
     * @param array<string, string> $known
     */
    private function branch(
        Stmt\If_ $if,
        Unit $unit,
        array &$known,
        bool &$protected,
        string $condition,
        int $depth
    ): void {
        $parts = [[$if->cond, $if->stmts]];
        foreach ($if->elseifs as $other) {
            $parts[] = [$other->cond, $other->stmts];
        }
        // "if (!confirm_sesskey()) { message } else { change }" protects the other parts, and not what follows.
        $isRefused = false;
        foreach ($parts as [$cond, $statements]) {
            $before = $protected;
            $chosen = $this->decides($cond, $unit, $known) ?: $condition;
            $protected = $protected || $this->wasChecked($chosen, $cond);
            $this->expression($cond, $unit, $known, $protected, $condition, $depth);
            $protected = $protected || $this->finder->findFirst([$cond], KeyCheck::compares(...)) !== null;
            $checked = $protected;
            // "if (!confirm_sesskey()) { stop }" protects what follows, "if (confirm_sesskey()) {}" only the block.
            $isRepeated = $this->wasChecked($chosen, $cond);
            $protected = $before || $this->startsWithKey($statements) || ($checked && !$isRepeated
                && ($this->stops($statements) || $this->enforces($cond)));
            $inner = $checked || $isRefused;
            $isRefused = $isRefused || KeyCheck::refuses($cond);
            $this->posted = $this->posted || $this->looksAtForm($cond);
            $chosen = $this->decides($cond, $unit, $known) ?: $condition;
            $this->block($statements, $unit, $known, $inner, $chosen, $depth);
            if ($inner && !$before && $depth === 0 && $chosen !== '') {
                // The page looks at the same parameter again later: "if ($action == 'add') { require_sesskey(); }".
                foreach ($this->textsIn($cond) as $text) {
                    $this->checkedValues["$chosen=$text"] = true;
                }
                // "if ($action !== '') { require_sesskey(); }" does it for all of them.
                $isAny = $cond instanceof Expr\Variable || (($cond instanceof Expr\BinaryOp\NotIdentical
                    || $cond instanceof Expr\BinaryOp\NotEqual) && $this->textsIn($cond) === ['']);
                if ($isAny) {
                    $this->checkedValues["$chosen=*"] = true;
                }
            }
        }
        if ($if->else !== null) {
            $inner = $protected || $isRefused;
            $before = $this->absent;
            // "if ($id) { ... } else { ... }": the second part runs without the parameter "id".
            $parameter = $this->requested($if->cond, $unit, $known);
            $this->absent = $parameter === null ? $before : [...$before, (string) strstr($parameter, ':', true)];
            $this->block($if->else->stmts, $unit, $known, $inner, $condition, $depth);
            $this->absent = $before;
        }
    }

    /**
     * "if (data_submitted() && !confirm_sesskey())"
     */
    private function looksAtForm(Expr $cond): bool
    {
        $names = [];
        foreach ($this->finder->findInstanceOf([$cond], Expr\FuncCall::class) as $call) {
            $names[] = $call->name instanceof Node\Name ? $call->name->toLowerString() : '';
        }
        return array_diff(['data_submitted', 'confirm_sesskey'], $names) === [];
    }

    /**
     * "if ($action) { require_sesskey(); }" in front of all actions.
     *
     * @param Node[] $statements
     */
    private function startsWithKey(array $statements): bool
    {
        $only = count($statements) === 1 ? reset($statements) : null;
        return $only instanceof Stmt\Expression && $this->enforces($only->expr);
    }

    /**
     * Whether the page has asked for the session key before for this value of the parameter.
     */
    private function wasChecked(string $parameter, Expr $cond): bool
    {
        foreach ($this->textsIn($cond) as $text) {
            if (isset($this->checkedValues["$parameter=$text"]) || isset($this->checkedValues["$parameter=*"])) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return string[]
     */
    private function textsIn(Expr $cond): array
    {
        if ($cond instanceof Node\Scalar\String_) {
            return [$cond->value];
        }
        // Texts inside of calls are names of parameters and not values that somebody compares with.
        $isList = $cond instanceof Expr\FuncCall && $cond->name instanceof Node\Name
            && $cond->name->toLowerString() === 'in_array';
        if ($cond instanceof Expr\CallLike && !$isList) {
            return [];
        }
        $texts = [];
        foreach ($cond->getSubNodeNames() as $name) {
            foreach (is_array($cond->{$name}) ? $cond->{$name} : [$cond->{$name}] as $part) {
                $part = $part instanceof Node\Arg || $part instanceof Node\ArrayItem ? $part->value : $part;
                $texts = $part instanceof Expr ? [...$texts, ...$this->textsIn($part)] : $texts;
            }
        }
        return $texts;
    }

    /**
     * "if (!$confirm) { question; exit; }": what follows runs only with the parameter.
     *
     * @param array<string, string> $known
     */
    private function askedBefore(Stmt\If_ $if, Unit $unit, array $known): ?string
    {
        if (
            !$if->cond instanceof Expr\BooleanNot || !$if->cond->expr instanceof Expr\Variable
            || $if->else !== null || $if->elseifs !== [] || !$this->stops($if->stmts)
        ) {
            return null;
        }
        $parameter = $this->decides($if->cond, $unit, $known);
        return preg_match(AccessRules::ACTION, (string) strstr($parameter, ':', true)) === 1 ? $parameter : null;
    }

    /**
     * @param Node[] $statements
     */
    private function stops(array $statements): bool
    {
        $last = end($statements);
        if ($last instanceof Stmt\Return_) {
            return true;
        }
        if (!$last instanceof Stmt\Expression) {
            return false;
        }
        $expr = $last->expr;
        return $expr instanceof Expr\Throw_ || $expr instanceof Expr\Exit_
            || ($expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
                && in_array($expr->name->toLowerString(), ['redirect', 'print_error'], true));
    }

    private function enforces(Expr $cond): bool
    {
        return $this->finder->findFirst($cond, static fn(Node $n): bool => $n instanceof Expr\FuncCall
            && $n->name instanceof Node\Name && $n->name->toLowerString() === 'require_sesskey') !== null;
    }

    /**
     * The parameter that starts an action, such as "delete", and not one that chooses what is shown.
     *
     * @param array<string, string> $known
     */
    private function decides(Expr $cond, Unit $unit, array $known): string
    {
        foreach ($this->finder->find($cond, static fn(Node $n): bool => $n instanceof Expr) as $part) {
            $parameter = $part instanceof Expr ? $this->parameter($part, $unit, $known) : null;
            $isRow = $parameter !== null && str_ends_with($parameter, self::ROW);
            $name = $parameter === null ? '' : (strstr($parameter, ':', true) ?: $parameter);
            if ($parameter !== null && !$isRow && !preg_match(self::NAVIGATION, $name)) {
                return $parameter;
            }
            if (
                $part instanceof Expr\FuncCall && $part->name instanceof Node\Name
                && $part->name->toLowerString() === 'data_submitted'
            ) {
                return Facts::SUBMITTED . ':';
            }
            // $_SERVER['REQUEST_METHOD'] === 'POST'
            if ($part instanceof Node\Scalar\String_ && $part->value === 'REQUEST_METHOD') {
                return Facts::SUBMITTED . ':';
            }
        }
        return '';
    }

    /**
     * @param array<string, string> $known
     */
    private function expression(
        Node $node,
        Unit $unit,
        array &$known,
        bool &$protected,
        string $condition,
        int $depth
    ): void {
        $nodes = $this->finder->find(
            [$node],
            static fn(Node $n): bool => $n instanceof Expr\CallLike || $n instanceof Expr\Assign
                || $n instanceof Expr\Include_
        );
        // Inner calls run before the assignment and before the call around them.
        foreach (array_reverse($nodes) as $part) {
            if ($part instanceof Expr\Assign) {
                $this->assign($part, $unit, $known);
            } elseif ($part instanceof Expr\Include_) {
                $file = $this->analysis->calls->included($unit, $part);
                if ($file !== null) {
                    $this->unit($file, $known, $protected, $condition, $depth);
                    $protected = $protected || $this->asksForKey($file);
                }
            } elseif ($part instanceof Expr\CallLike && !$part->isFirstClassCallable()) {
                $call = $this->calls[spl_object_id($part)] ??= $this->analysis->calls->describe($unit, $part);
                $this->call($call, $unit, $known, $protected, $condition, $depth);
            }
        }
    }

    /**
     * @param array<string, string> $known
     */
    private function assign(Expr\Assign $assign, Unit $unit, array &$known): void
    {
        $target = $assign->var;
        if ($target instanceof Expr\Variable && is_string($target->name)) {
            $parameter = $this->parameter($assign->expr, $unit, $known);
            if ($parameter !== null) {
                $known[$target->name] = $parameter;
            } else {
                unset($known[$target->name]);
            }
            return;
        }
        if ($target instanceof Expr\Array_ || $target instanceof Expr\List_) {
            $validated = $this->parameter($assign->expr, $unit, $known) !== null;
            foreach ($target->items as $item) {
                if ($validated && $item?->value instanceof Expr\Variable && is_string($item->value->name)) {
                    $name = $item->key instanceof Node\Scalar\String_ ? $item->key->value : $item->value->name;
                    $known[$item->value->name] = $name . ':';
                }
            }
        }
    }

    /**
     * Name and type of the request parameter that an expression holds.
     *
     * @param array<string, string> $known
     */
    public function parameter(?Expr $expr, Unit $unit, array $known): ?string
    {
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $known[$expr->name] ?? null;
        }
        if ($expr instanceof Expr\Cast) {
            return $this->parameter($expr->expr, $unit, $known);
        }
        if ($expr instanceof Expr\Assign) {
            return $this->parameter($expr->expr, $unit, $known);
        }
        // optional_param('do', '', PARAM_ALPHA) ?: optional_param('action', '', PARAM_ALPHA)
        if ($expr instanceof Expr\Ternary && $expr->if === null) {
            return $this->parameter($expr->cond, $unit, $known) ?? $this->parameter($expr->else, $unit, $known);
        }
        if ($expr instanceof Expr\PropertyFetch) {
            // A field of a row that a parameter has chosen.
            $from = $this->parameter($expr->var, $unit, $known);
            return $from !== null && str_ends_with($from, self::ROW) ? $from : null;
        }
        if ($expr instanceof Expr\MethodCall) {
            return $this->chosenRow($expr, $unit, $known);
        }
        if ($expr instanceof Expr\ArrayDimFetch) {
            $from = $this->parameter($expr->var, $unit, $known);
            return $from !== null && $expr->dim instanceof Node\Scalar\String_ ? $expr->dim->value . ':' : $from;
        }
        if ($expr instanceof Expr\StaticCall && $expr->name instanceof Node\Identifier) {
            return $expr->name->toLowerString() === 'validate_parameters' ? 'parameters:' : null;
        }
        if ($expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name && !$expr->isFirstClassCallable()) {
            $name = $expr->name->toLowerString();
            $arguments = $expr->getArgs();
            if (preg_match('/^(required|optional)_param(_array)?$/', $name, $match)) {
                $type = $arguments[$match[1] === 'required' ? 1 : 2]->value ?? null;
                $type = $type instanceof Expr\ConstFetch ? $type->name->toString() : '';
                $first = $arguments[0]->value ?? null;
                return ($first instanceof Node\Scalar\String_ ? $first->value : '?') . ':' . $type;
            }
            if (in_array($name, ['trim', 'intval', 'strtolower', 'clean_param'], true)) {
                return $this->parameter($arguments[0]->value ?? null, $unit, $known);
            }
        }
        return null;
    }

    /**
     * A row that is loaded by its id. When its course is checked, then the row is checked too.
     *
     * @param array<string, string> $known
     */
    private function chosenRow(Expr\MethodCall $expr, Unit $unit, array $known): ?string
    {
        if (!$expr->name instanceof Node\Identifier || $expr->isFirstClassCallable()) {
            return null;
        }
        $conditions = $expr->getArgs()[1]->value ?? null;
        if ($expr->name->toLowerString() !== 'get_record' || !$conditions instanceof Expr\Array_) {
            return null;
        }
        foreach ($conditions->items as $item) {
            $parameter = $this->parameter($item->value, $unit, $known);
            if ($parameter !== null && $item->key instanceof Node\Scalar\String_ && $item->key->value === 'id') {
                return strstr($parameter, ':', true) . self::ROW;
            }
        }
        return null;
    }

    /**
     * @param array<string, string> $known
     */
    private function call(Call $call, Unit $unit, array $known, bool &$protected, string $condition, int $depth): void
    {
        if ($call->target === null) {
            $this->core($call, $unit, $known, $protected, $condition, $depth);
            return;
        }
        $inner = [];
        foreach ($call->target->params() as $position => $param) {
            if (!$param->var instanceof Expr\Variable || !is_string($param->var->name)) {
                continue;
            }
            $parameter = $this->parameter($call->argument($position, $param->var->name), $unit, $known);
            if ($parameter !== null) {
                $inner[$param->var->name] = $parameter;
            }
        }
        $this->unit($call->target, $inner, $protected, $condition, $depth + 1);
        if (!$protected && $this->asksForKey($call->target)) {
            $protected = true;
        }
    }

    /**
     * Whether a function asks for the session key at its beginning, outside of conditions.
     */
    private function asksForKey(Unit $unit): bool
    {
        if (!isset($this->asks[$unit->id])) {
            $this->asks[$unit->id] = false;
            $this->asks[$unit->id] = $this->looksForKey($unit);
        }
        return $this->asks[$unit->id];
    }

    private function looksForKey(Unit $unit): bool
    {
        foreach ($unit->statements as $statement) {
            if (!$statement instanceof Stmt\Expression && !$statement instanceof Stmt\Return_) {
                if (!$statement instanceof Stmt\If_ || !$this->stops($statement->stmts)) {
                    continue;
                }
                $statement = $statement->cond;
            }
            foreach ($this->finder->findInstanceOf([$statement], Expr\CallLike::class) as $node) {
                $call = $this->analysis->calls->describe($unit, $node);
                $isForm = in_array($call->name, ['get_data', 'is_submitted'], true) && $this->analysis->calls->isForm($call);
                if ($isForm || $call->isFunction('require_sesskey', 'confirm_sesskey')) {
                    return true;
                }
                if ($call->target !== null && $this->asksForKey($call->target)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param array<string, string> $known
     */
    private function core(Call $call, Unit $unit, array $known, bool &$protected, string $condition, int $depth): void
    {
        $place = $unit->file->path . ':' . $call->line();
        if (
            $call->isFunction('require_sesskey', 'confirm_sesskey')
            || (in_array($call->name, ['get_data', 'is_submitted', 'is_cancelled'], true)
                && $this->analysis->calls->isForm($call))
            || $call->isFunction('admin_get_root')
        ) {
            $protected = $protected || $call->name !== 'is_cancelled';
            return;
        }
        // Some plugins have used tokens of their own since before require_sesskey() existed.
        if (preg_match('/^(valid|validate|check|verify|require|confirm)_?\w*(token|nonce)$/i', $call->name)) {
            $protected = true;
            return;
        }
        $isContext = $call->name === 'instance' && preg_match('/context\w*$/', (string) $call->class);
        $position = $isContext ? 0 : (self::SCOPES[$call->name] ?? null);
        if ($position !== null) {
            $parameter = $this->parameter($call->argument($position), $unit, $known);
            if ($parameter !== null) {
                $this->facts->scopes[(string) strstr($parameter, ':', true)] = $place;
            }
            return;
        }
        if ($call->isFunction('redirect')) {
            $this->redirect($call, $unit, $known, $place);
            return;
        }
        if ($call->isFunction(...self::FILES)) {
            $this->path($call, $unit, $known, $place);
        }
        $isChange = $call->isDatabase() ? in_array($call->name, self::CHANGES, true)
            : $call->node instanceof Expr\FuncCall && in_array($call->name, self::CORE_CHANGES, true);
        $table = $call->isDatabase() ? $this->analysis->code->constant($call->argument(0), $unit->class) : null;
        $isRecord = is_string($table) && preg_match('/log|audit|cache|history|view|visit/', $table) === 1;
        if ($isChange && !$protected && $condition !== '' && !$isRecord) {
            $what = is_string($table) && preg_match('/^\w+$/', $table) ? "the table $table" : "$call->name()";
            $this->facts->changes[$place] ??= ['unit' => $unit, 'line' => $call->line(), 'what' => $what,
                'parameter' => (string) strstr($condition, ':', true), 'near' => $depth < 2, 'deep' => $depth > 3,
                'posted' => $this->posted];
        }
        if ($call->isDatabase() && $call->name === 'record_exists') {
            $this->compared($call, $call->argument(1), $unit, $known);
        }
        if ($call->isDatabase() && in_array($call->name, self::READS, true) && is_string($table)) {
            $conditions = $call->argument($call->name === 'set_field' ? 3 : ($call->name === 'get_field' ? 2 : 1));
            foreach ($conditions instanceof Expr\Array_ ? $conditions->items : [] as $item) {
                $parameter = $this->requested($item->value, $unit, $known);
                $isPerson = $item->key instanceof Node\Scalar\String_
                    && preg_match('/^(user|student)id$/', $item->key->value);
                if ($isPerson && $parameter !== null) {
                    $this->facts->people[$place] ??= ['unit' => $unit, 'line' => $call->line(),
                        'parameter' => (string) strstr($parameter, ':', true)];
                }
            }
            $this->compared($call, $conditions, $unit, $known);
            if ($conditions instanceof Expr\Array_ && count($conditions->items) === 1) {
                $item = $conditions->items[0];
                $parameter = $this->requested($item->value, $unit, $known);
                $isRow = $item->key instanceof Node\Scalar\String_ && $item->key->value === 'id' && $parameter !== null;
                if ($isRow && !$this->isCheckedLater($call, $unit)) {
                    $this->facts->rows[$place] ??= ['table' => $table, 'parameter' => (string) strstr($parameter, ':', true),
                        'unit' => $unit, 'line' => $call->line(), 'without' => $this->absent,
                        'write' => $call->name === 'delete_records'
                            || $call->name === 'set_field'];
                }
            }
        }
    }

    /**
     * The row is handed to a function that demands a capability: require_view($page).
     */
    private function isCheckedLater(Call $call, Unit $unit): bool
    {
        $assigned = $this->finder->findFirst($unit->statements, static fn(Node $n): bool => $n instanceof Expr\Assign
            && $n->expr === $call->node && $n->var instanceof Expr\Variable);
        $name = $assigned instanceof Expr\Assign && $assigned->var instanceof Expr\Variable ? $assigned->var->name : null;
        foreach ($name === null ? [] : $this->analysis->calls->calls($unit) as $later) {
            $argument = $later->argument(0);
            if ($later->target === null || !$argument instanceof Expr\Variable || $argument->name !== $name) {
                continue;
            }
            foreach ($this->analysis->calls->calls($later->target) as $inner) {
                if ($inner->name === 'require_capability') {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Some plugins have a function that only checks that a row belongs to a board or an activity.
     *
     * @param array<string, string> $known
     */
    private function compared(Call $call, ?Expr $conditions, Unit $unit, array $known): void
    {
        $isEnforced = $call->name === 'record_exists' || $this->finder->findFirst(
            $call->node->getArgs(),
            static fn(Node $n): bool => $n instanceof Expr\ConstFetch && $n->name->toString() === 'MUST_EXIST'
        ) !== null;
        if (!$isEnforced || !$conditions instanceof Expr\Array_ || count($conditions->items) < 2) {
            return;
        }
        // The row that is looked for is "id", or else the first field: ['source' => $recordid, 'activity' => $activityid].
        $names = [];
        foreach ($conditions->items as $item) {
            $parameter = $this->requested($item->value, $unit, $known);
            if ($item->key instanceof Node\Scalar\String_ && $parameter !== null) {
                $names[$item->key->value] = (string) strstr($parameter, ':', true);
            }
        }
        $name = $names['id'] ?? reset($names);
        if ($name !== false) {
            $this->facts->compared[$name] = true;
        }
    }

    /**
     * PARAM_FILE and PARAM_PATH remove "..", the types for free text do not.
     *
     * @param array<string, string> $known
     */
    private function path(Call $call, Unit $unit, array $known, string $place): void
    {
        $argument = $call->argument(0);
        foreach ($argument === null ? [] : $this->finder->findInstanceOf([$argument], Expr::class) as $part) {
            $parameter = $this->requested($part, $unit, $known);
            if (
                $argument !== null && $parameter !== null
                && preg_match('/:PARAM_(RAW|RAW_TRIMMED|TEXT|NOTAGS|CLEAN)$/', $parameter)
            ) {
                $this->facts->paths[$place] = ['unit' => $unit, 'line' => $call->line(), 'what' => $call->name,
                    'parameter' => (string) strstr($parameter, ':', true),
                    'prefixed' => $this->isPrefixed($argument, $part)];
            }
        }
    }

    /**
     * "files/default-$name": the directory "default-.." would have to exist before anybody can leave this one.
     */
    private function isPrefixed(Expr $path, Expr $value): bool
    {
        $before = $this->finder->findFirst([$path], static function (Node $node) use ($value): bool {
            if ($node instanceof Expr\BinaryOp\Concat) {
                $left = $node->left instanceof Expr\BinaryOp\Concat ? $node->left->right : $node->left;
                return $node->right === $value && $left instanceof Node\Scalar\String_
                    && !preg_match('~(^|[/\\\\])$~', $left->value);
            }
            foreach ($node instanceof Node\Scalar\InterpolatedString ? $node->parts : [] as $number => $part) {
                $left = $part === $value ? ($node->parts[$number - 1] ?? null) : null;
                if ($left instanceof Node\InterpolatedStringPart && !preg_match('~[/\\\\]$~', $left->value)) {
                    return true;
                }
            }
            return false;
        });
        return $before !== null;
    }

    /**
     * Like parameter(), but without values that come from a row.
     *
     * @param array<string, string> $known
     */
    private function requested(?Expr $expr, Unit $unit, array $known): ?string
    {
        $parameter = $this->parameter($expr, $unit, $known);
        return $parameter !== null && str_ends_with($parameter, self::ROW) ? null : $parameter;
    }

    /**
     * The address went through a function such as validate_redirect() before.
     *
     * @param array<string, string> $known
     */
    private function isValidated(string $parameter, Call $redirect, Unit $unit, array $known): bool
    {
        foreach ($this->analysis->calls->calls($unit) as $call) {
            $isCheck = preg_match('/valid|verif|allow|trust|check|local_?url/i', $call->name) === 1;
            if ($call->line() >= $redirect->line() || !$isCheck) {
                continue;
            }
            foreach ($call->node->isFirstClassCallable() ? [] : $call->node->getArgs() as $argument) {
                if (strstr($this->parameter($argument->value, $unit, $known) ?? ':', ':', true) === $parameter) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param array<string, string> $known
     */
    private function redirect(Call $call, Unit $unit, array $known, string $place): void
    {
        $target = $call->argument(0);
        if ($target instanceof Expr\Variable && is_string($target->name) && !isset($known[$target->name])) {
            $name = $target->name;
            $before = $this->finder->find($unit->statements, static fn(Node $n): bool => $n instanceof Expr\Assign
                && $n->var instanceof Expr\Variable && $n->var->name === $name && $n->getStartLine() <= $call->line());
            foreach (array_reverse($before) as $assigned) {
                $value = $assigned instanceof Expr\Assign ? $assigned->expr : null;
                $target = $value ?? $target;
                $holder = $value instanceof Expr\New_ && !$value->isFirstClassCallable()
                    ? $value->getArgs()[0]->value ?? null : $value;
                // $url = only_here($url) replaces the value. Under a condition the earlier one may still be there.
                $isReplaced = $value instanceof Expr\FuncCall && !($value->name instanceof Node\Name
                    && in_array($value->name->toLowerString(), ['urldecode', 'rawurldecode', 'trim', 'optional_param',
                    'required_param'], true));
                if ($isReplaced || $this->parameter($holder, $unit, $known) !== null) {
                    break;
                }
            }
        }
        if ($target instanceof Expr\New_ && !$target->isFirstClassCallable()) {
            $target = $target->getArgs()[0]->value ?? null;
        }
        $parameter = $this->parameter($target, $unit, $known);
        if ($parameter !== null && preg_match('/:PARAM_(URL|RAW|RAW_TRIMMED|TEXT|NOTAGS|CLEAN)$/', $parameter)) {
            $this->facts->redirects[$place] = ['unit' => $unit, 'line' => $call->line(),
                'parameter' => (string) strstr($parameter, ':', true),
                'checked' => $this->keyed->has($unit->file->path, $call->line())
                    || $this->isValidated((string) strstr($parameter, ':', true), $call, $unit, $known)];
        }
    }
}
