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
use PhpParser\NodeFinder;
use PluginProof\Code\Call;
use PluginProof\Code\CallResolver;
use PluginProof\Code\CodeBase;
use PluginProof\Code\Unit;

/**
 * Lists the checks and effects of an entry point, following calls through the whole plugin.
 */
final class GuardFinder
{
    private const DEPTH = 12;

    private const WRITES = ['insert_record', 'insert_records', 'insert_record_raw', 'update_record', 'update_record_raw',
        'set_field', 'set_field_select', 'delete_records', 'delete_records_select', 'delete_records_list',
        'delete_records_subquery', 'execute', 'import_record'];

    private const READS = ['get_record', 'get_records', 'get_records_select', 'get_records_sql', 'get_records_list',
        'get_records_menu', 'get_records_sql_menu', 'get_records_select_menu', 'get_record_sql', 'get_record_select',
        'get_recordset', 'get_recordset_sql', 'get_recordset_select', 'get_field', 'get_field_sql', 'get_field_select',
        'get_fieldset', 'get_fieldset_sql', 'get_fieldset_select', 'count_records', 'count_records_select',
        'count_records_sql'];

    /** Core functions that change data or settings. */
    private const CORE_WRITES = ['set_config', 'unset_config', 'set_user_preference', 'unset_user_preference',
        'delete_course', 'delete_user', 'user_delete_user', 'user_update_user', 'user_create_user', 'role_assign',
        'role_unassign', 'groups_add_member', 'groups_remove_member', 'groups_delete_group', 'groups_create_group',
        'message_send', 'email_to_user', 'grade_update', 'course_delete_module', 'set_coursemodule_visible',
        'enrol_user', 'unenrol_user', 'file_save_draft_area_files', 'purge_all_caches'];

    /** @var array<string, Guard[]> */
    private array $direct = [];

    private const FOREIGN_CHECK = '/^(require_\w+|(check|ensure|assert|verify)_?(\w+_)?'
        . '(login|loggedin|view|access|permissions?|capability|capabilities|can_\w+))$/';

    private readonly NodeFinder $finder;

    public function __construct(private readonly CodeBase $code, private readonly CallResolver $calls)
    {
        $this->finder = new NodeFinder();
    }

    /**
     * @return Guard[] In the order in which the code meets them.
     */
    public function forEntryPoint(EntryPoint $entry): array
    {
        $result = [];
        $seen = [];
        foreach ($entry->units as $unit) {
            $this->follow($unit, [$unit->label()], $result, $seen);
        }
        return $result;
    }

    /**
     * All units of the plugin that an entry point reaches.
     *
     * @return array<string, Unit>
     */
    public function reached(EntryPoint $entry): array
    {
        $guards = [];
        $seen = [];
        foreach ($entry->units as $unit) {
            $this->follow($unit, [$unit->label()], $guards, $seen);
        }
        return array_intersect_key($this->code->units, $seen);
    }

    /**
     * @param string[] $path
     * @param Guard[] $result
     * @param array<string, bool> $seen
     */
    private function follow(Unit $unit, array $path, array &$result, array &$seen): void
    {
        if (isset($seen[$unit->id]) || count($path) > self::DEPTH) {
            return;
        }
        $seen[$unit->id] = true;
        foreach ($this->calls->calls($unit) as $index => $call) {
            $guard = $this->directGuards($unit)[$index] ?? null;
            if ($guard !== null) {
                $result[] = new Guard($guard->type, $guard->detail, $guard->enforced, $unit, $guard->line, $path);
            }
            if ($call->target !== null) {
                $this->follow($call->target, [...$path, $call->target->label()], $result, $seen);
            }
        }
        // $token == sha1($userid . $secret), as in the calendar export of Moodle.
        $signature = $this->finder->findFirst($unit->statements, self::isSignature(...))
            ?? Refusals::wrongToken($unit->statements);
        if ($signature !== null) {
            $result[] = new Guard(Guard::TOKEN, 'signature', false, $unit, $signature->getStartLine(), $path);
        }
        $key = $this->finder->findFirst($unit->statements, KeyCheck::compares(...));
        if ($key !== null) {
            $result[] = new Guard(Guard::SESSKEY, 'sesskey()', false, $unit, $key->getStartLine(), $path);
        }
        foreach ($this->calls->includes($unit) as $file) {
            $this->follow($file, [...$path, $file->label()], $result, $seen);
        }
    }

    private static function isSignature(Node $node): bool
    {
        if (
            !$node instanceof Expr\BinaryOp\Equal && !$node instanceof Expr\BinaryOp\Identical
            && !$node instanceof Expr\BinaryOp\NotEqual && !$node instanceof Expr\BinaryOp\NotIdentical
        ) {
            return false;
        }
        foreach ([$node->left, $node->right] as $side) {
            $isHash = $side instanceof Expr\FuncCall && $side->name instanceof Node\Name
                && in_array($side->name->toLowerString(), ['sha1', 'md5', 'hash', 'hash_hmac'], true);
            if ($isHash) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array<int, Guard> Guards by the number of the call.
     */
    private function directGuards(Unit $unit): array
    {
        if (!isset($this->direct[$unit->id])) {
            $this->direct[$unit->id] = [];
            $enforcing = Refusals::in($unit->statements);
            foreach ($this->calls->calls($unit) as $index => $call) {
                $found = $this->classify($unit, $call);
                if ($found !== null) {
                    [$type, $detail, $enforced] = $found;
                    $enforced = $enforced || isset($enforcing[spl_object_id($call->node)]);
                    $this->direct[$unit->id][$index] = new Guard($type, $detail, $enforced, $unit, $call->line());
                }
            }
        }
        return $this->direct[$unit->id];
    }

    /**
     * @return array{string, string, bool}|null Type, detail and whether it is enforced.
     */
    private function classify(Unit $unit, Call $call): ?array
    {
        if ($call->target !== null) {
            return null;
        }
        if ($call->node instanceof Expr\FuncCall) {
            return $this->classifyFunction($unit, $call);
        }
        if ($call->isDatabase()) {
            if (in_array($call->name, self::WRITES, true)) {
                return [Guard::WRITE, $this->table($unit, $call), true];
            }
            return in_array($call->name, self::READS, true) ? [Guard::READ, $this->table($unit, $call), true] : null;
        }
        if ($call->name === 'validate_context') {
            return [Guard::LOGIN, 'validate_context', true];
        }
        if (in_array($call->name, ['get_data', 'is_submitted'], true) && $this->calls->isForm($call)) {
            return [Guard::SESSKEY, 'form', true];
        }
        if ($call->isMethod('is_uservisible', 'can_access_course', 'can_view')) {
            return [Guard::VISIBLE, $call->name, false];
        }
        if ($call->isMethod('delete_area_files', 'create_file_from_string', 'create_file_from_pathname')) {
            return [Guard::WRITE, 'files', true];
        }
        // An object of another plugin, such as the activity that a subplugin belongs to. What it checks is not known.
        if (!$call->node instanceof Expr\New_ && preg_match(self::FOREIGN_CHECK, $call->name)) {
            return [Guard::LOGIN, $call->name . '() of other code', false];
        }
        return null;
    }

    /**
     * @return array{string, string, bool}|null
     */
    private function classifyFunction(Unit $unit, Call $call): ?array
    {
        return match ($call->name) {
            'require_login', 'require_course_login' => [Guard::LOGIN, $call->name, true],
            // Functions of Moodle that call require_login() themselves.
            'useredit_setup_preference_page' => [Guard::LOGIN, $call->name, true],
            'require_user_key_login' => [Guard::LOGIN, $call->name, true],
            // Checks login, context and the right to see the question itself.
            'question_pluginfile' => [Guard::LOGIN, $call->name, true],
            'isloggedin' => [Guard::LOGIN, $call->name, false],
            'require_admin' => [Guard::CAPABILITY, 'moodle/site:config', true],
            // is_siteadmin($id) says nothing about the person who opens the page.
            'is_siteadmin' => $call->argument(0) === null || self::isUser($call->argument(0))
                ? [Guard::CAPABILITY, 'moodle/site:config', false] : null,
            'admin_externalpage_setup' => [Guard::CAPABILITY, 'admin page ' . $this->text($unit, $call->argument(0)), true],
            'require_capability' => [Guard::CAPABILITY, $this->text($unit, $call->argument(0)), true],
            'has_capability' => [Guard::CAPABILITY, $this->text($unit, $call->argument(0)), false],
            'question_require_capability_on' => [Guard::CAPABILITY,
                'moodle/question:' . $this->text($unit, $call->argument(1)), true],
            'question_has_capability_on' => [Guard::CAPABILITY,
                'moodle/question:' . $this->text($unit, $call->argument(1)), false],
            'require_all_capabilities', 'require_any_capability' => [Guard::CAPABILITY,
                $this->text($unit, $call->argument(0)), true],
            'has_any_capability', 'has_all_capabilities', 'has_coursecontact_role' => [Guard::CAPABILITY,
                $this->text($unit, $call->argument(0)), false],
            'require_sesskey', 'confirm_sesskey', 'data_submitted_and_confirmed' => [Guard::SESSKEY, $call->name,
                $call->name === 'require_sesskey'],
            'is_enrolled', 'can_access_course' => [Guard::VISIBLE, $call->name, false],
            'groups_is_member', 'groups_group_visible', 'groups_user_groups_visible', 'groups_get_activity_group',
            'groups_get_course_group', 'groups_get_activity_allowed_groups', 'groups_get_user_groups',
            'groups_get_all_groups', 'groups_get_activity_groupmode', 'groups_get_course_groupmode' => [Guard::GROUPS,
                $call->name, false],
            'hash_equals', 'openssl_verify', 'sodium_crypto_sign_verify_detached' => [Guard::TOKEN, $call->name, false],
            // Pages for other programs that send name and password with each request.
            'validate_internal_user_password', 'authenticate_user_login' => [Guard::TOKEN, $call->name, false],
            'send_stored_file', 'send_file', 'send_temp_file' => [Guard::OUTPUT, $call->name, true],
            default => in_array($call->name, self::CORE_WRITES, true) ? [Guard::WRITE, $call->name . '()', true] : null,
        };
    }

    private static function isUser(Expr $expr): bool
    {
        $holder = $expr instanceof Expr\PropertyFetch ? $expr->var : $expr;
        return $holder instanceof Expr\Variable && $holder->name === 'USER';
    }

    private function table(Unit $unit, Call $call): string
    {
        $table = $this->code->constant($call->argument(0), $unit->class);
        if (!is_string($table)) {
            return '?';
        }
        return preg_match('/\{(\w+)\}/', $table, $match) ? $match[1] : (strlen($table) < 60 ? $table : '?');
    }

    private function text(Unit $unit, ?Expr $expr): string
    {
        $value = $this->code->constant($expr, $unit->class);
        if (is_array($value)) {
            return implode(', ', array_map(static fn(mixed $v): string => is_string($v) ? $v : '?', $value));
        }
        return is_string($value) && $value !== '' ? $value : '?';
    }
}
