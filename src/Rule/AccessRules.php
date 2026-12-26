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
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Code\Call;
use PluginProof\Code\Unit;
use PluginProof\Entry\AccessRow;
use PluginProof\Entry\Guard;
use PluginProof\Entry\Kind;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Flow\Schema;
use PluginProof\Flow\Step;

/**
 * Who may do what: login, capability, session key, ownership, groups, and checks at the time a task runs.
 */
final class AccessRules
{
    /** Variables that config.php sets. */
    private const GLOBALS = ['CFG', 'DB', 'USER', 'PAGE', 'OUTPUT', 'COURSE', 'SITE', 'SESSION', 'ADMIN', 'PERF', 'FULLME',
        'ME', 'SCRIPT', 'FULLSCRIPT', 'FILTERLIB_PRIVATE', 'THEME', 'ACCESSLIB_PRIVATE'];

    /** Fields that say to whom or to which activity a row belongs. */
    private const LINK = '/^(course|cm|coursemodule|\w+id)$/';

    /** Tables that a page reads for its frame. */
    private const NAMES = ['user', 'course', 'course_modules', 'modules'];

    /** Fields that note who made a change. */
    private const AUTHOR = '/^((user_?)(modified|created|updated)|modifierid|creatorid|'
        . '(modified|created|updated|changed|edited|added)_?(by|user)(id)?)$/';

    /** Parameters that start an action. */
    public const ACTION = '/act|del|confirm|do$|^op|cmd|command|save|submit|able|toggle|hide|show|move|^up$|^down$|'
        . 'reset|remove|add|approve|revoke|run|sync|retry|apply|update|create|assign|publish|send/i';

    /** Functions that return people of a whole course. */
    private const PEOPLE = ['get_enrolled_users', 'get_enrolled_sql', 'get_enrolled_with_capabilities_join',
        'get_role_users'];

    /** Functions that follow the group mode. */
    private const GROUP_CHECKS = ['groups_get_activity_group', 'groups_get_activity_allowed_groups', 'groups_group_visible',
        'groups_user_groups_visible', 'groups_get_course_group', 'groups_print_activity_menu', 'groups_print_course_menu',
        'groups_get_activity_groupmode', 'groups_get_course_groupmode'];

    /** Functions that check whether a person may enter a course or activity. */
    private const CONTEXT_CHECKS = ['validate_context' => 1, 'require_login' => 1, 'validate_courses' => 1];

    private readonly NodeFinder $finder;
    private readonly Schema $schema;

    /** @var array<string, array<string, true>> Names of fields used in a unit. */
    private array $names = [];

    public function __construct(private readonly Analysis $analysis, private readonly Collector $findings)
    {
        $this->finder = new NodeFinder();
        $this->schema = new Schema($analysis->plugin);
    }

    public function run(): void
    {
        $request = new Request($this->analysis);
        foreach ($this->analysis->table as $row) {
            $facts = $request->follow($row->entry);
            $this->login($row);
            $this->capability($row, $facts);
            $this->changes($row, $facts);
            $this->rows($row, $facts);
            $this->groups($row, $facts);
            $this->service($row, $facts);
            $this->task($row);
            $this->hiddenGrades($row, $facts);
            // A signed address was written by the site itself.
            foreach ($row->of(Guard::TOKEN) === [] ? $facts->redirects : [] as $redirect) {
                $this->add(
                    'open-redirect',
                    Finding::MEDIUM,
                    $redirect['checked'] ? Finding::SUSPECTED : Finding::TRACED,
                    $redirect['unit'],
                    $redirect['line'],
                    "The request parameter \"{$redirect['parameter']}\" can send people to any other site",
                    $redirect['parameter'],
                    'Use PARAM_LOCALURL.'
                );
            }
            foreach ($facts->paths as $path) {
                $this->add(
                    'unsafe-path',
                    Finding::HIGH,
                    $path['prefixed'] ? Finding::SUSPECTED : Finding::TRACED,
                    $path['unit'],
                    $path['line'],
                    "The request parameter \"{$path['parameter']}\" is part of the path for {$path['what']}() "
                        . 'and may contain "../"',
                    $path['parameter'],
                    'Use PARAM_FILE for the name of a file, or keep files in the file storage of Moodle.'
                );
            }
        }
    }

    /**
     * @param Step[] $steps
     */
    private function add(
        string $rule,
        string $severity,
        string $level,
        Unit $unit,
        int $line,
        string $message,
        string $subject,
        string $advice,
        array $steps = []
    ): void {
        $file = $unit->file->path;
        $this->findings->add(new Finding($rule, $severity, $level, $file, $line, $message, $subject, $steps, $advice));
    }

    private function login(AccessRow $row): void
    {
        if ($row->login() !== AccessRow::MISSING || $row->of(Guard::TOKEN) !== []) {
            return;
        }
        $writes = $row->of(Guard::WRITE);
        $touched = $writes !== [] ? $writes : [...$row->of(Guard::READ), ...$row->of(Guard::OUTPUT)];
        if ($touched === [] || $row->capability() === AccessRow::PRESENT) {
            return;
        }
        // Pages without a session are open on purpose. What they do instead of a login is for a person to judge.
        $isPublic = $row->entry->kind !== Kind::Page || $this->hasNoSession($row->entry->units[0])
            || $this->isDeclaredPublic($row->entry->units[0]);
        // Reading only the table of users is mostly the own record, which is empty without a login.
        // The same goes for the names of the course, for example around a picture with letters to copy.
        $details = array_map(static fn(Guard $g): string => $g->detail, $touched);
        $isPublic = $isPublic || $writes === [] && array_diff($details, self::NAMES) === [];
        $isPublic = $isPublic || $this->readsByCode($row, $writes !== [])
            || $this->needsOtherFile($row->entry->units[0]);
        $first = $touched[0];
        $what = $first->detail === '?' ? 'the database' : $first->detail;
        $does = $first->type === Guard::WRITE ? 'changes' : 'reads';
        $this->add(
            'missing-login',
            $first->type === Guard::WRITE && !$isPublic ? Finding::HIGH : Finding::MEDIUM,
            $isPublic ? Finding::SUSPECTED : Finding::TRACED,
            $row->entry->units[0],
            $row->entry->line(),
            "The {$row->entry->kind->value} {$row->entry->name} $does $what without a login",
            $row->entry->name,
            'Call require_login() first. If the page is public on purpose, say so in a suppression.',
            [new Step("$what is used", $first->unit->file->path, $first->line)]
        );
    }

    /**
     * Pages of login methods, and pages where a comment says that the login is left out or checked elsewhere.
     */
    private function isDeclaredPublic(Unit $unit): bool
    {
        $says = '~RequireLogin|ignore[^\n]{0,40}login|(no|without)\s(a\s)?login|'
            . 'login[^\n;]{0,30}(not (needed|required|necessary)|elsewhere|on purpose)~i';
        // The service that takes the payment calls these pages.
        $isCallback = $this->analysis->plugin->type() === 'paygw'
            && preg_match('~(callback|webhook|notif|ipn|result|return)\w*\.php$~', $unit->file->path);
        return $isCallback || $this->analysis->plugin->type() === 'auth'
            || preg_match($says, $this->analysis->plugin->read($unit->file->path)) === 1;
    }

    /**
     * Whether rows are found by a code that only its owner knows, as when a certificate is verified.
     * For changes the code must be a long one.
     */
    private function readsByCode(AccessRow $row, bool $isChange): bool
    {
        $names = $isChange ? '/(token|hash|secret)$/' : '/(code|token|hash|secret|uuid|guid)$/';
        foreach ($this->analysis->guards->reached($row->entry) as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                $conditions = $call->isDatabase() ? $call->argument(1) : null;
                foreach ($conditions instanceof Expr\Array_ ? $conditions->items : [] as $item) {
                    if (
                        $item->key instanceof Node\Scalar\String_
                        && preg_match($names, $item->key->value)
                    ) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Part of a page that uses variables of the file that includes it. Opened alone it stops with an error.
     */
    private function needsOtherFile(Unit $unit): bool
    {
        if ($unit->node !== null || $this->analysis->calls->includes($unit) !== []) {
            return false;
        }
        $isInside = static fn(Node $n): bool => $n instanceof Node\FunctionLike || $n instanceof Node\Stmt\ClassLike;
        $names = [];
        foreach ($this->finder->find($unit->statements, $isInside) as $inner) {
            foreach ($this->finder->findInstanceOf([$inner], Expr\Variable::class) as $variable) {
                $names[spl_object_id($variable)] = true;
            }
        }
        $known = array_fill_keys(self::GLOBALS, true);
        $used = [];
        foreach ($this->finder->find($unit->statements, static fn(Node $n): bool => true) as $node) {
            // Everything but $x->y gives the variable a value, or may do so.
            $holder = $node instanceof Expr\MethodCall || $node instanceof Expr\PropertyFetch ? $node->var : null;
            if ($holder instanceof Expr\Variable && is_string($holder->name) && !isset($names[spl_object_id($holder)])) {
                $used[$holder->name] = true;
                $names[spl_object_id($holder)] = true;
            }
        }
        foreach ($this->finder->findInstanceOf($unit->statements, Expr\Variable::class) as $variable) {
            if (!isset($names[spl_object_id($variable)])) {
                $known[is_string($variable->name) ? $variable->name : ''] = true;
            }
        }
        return array_diff_key($used, $known) !== [];
    }

    private function hasNoSession(Unit $unit): bool
    {
        return $this->finder->findFirst($unit->statements, static fn(Node $n): bool => $n instanceof Node\Scalar\String_
            && $n->value === 'NO_MOODLE_COOKIES') !== null;
    }

    private function capability(AccessRow $row, Facts $facts): void
    {
        $kind = $row->entry->kind;
        if (
            !$kind->isRequest() || $row->capability() !== AccessRow::MISSING || $row->login() === AccessRow::MISSING
            || in_array($kind, [Kind::DynamicForm, Kind::DynamicTable, Kind::Report], true)
        ) {
            return;
        }
        $writes = array_values(array_filter(
            $row->of(Guard::WRITE),
            static fn(Guard $g): bool => !str_contains($g->detail, 'preference') && $g->detail !== '?'
        ));
        $otherChecks = [...$row->of(Guard::VISIBLE), ...$row->of(Guard::TOKEN)];
        // Settings of the site belong to nobody.
        $isSetting = static fn(Guard $g): bool => str_starts_with($g->detail, 'set_config');
        $settings = array_values(array_filter($writes, $isSetting));
        if ($this->getsToken($row->entry->units[0])) {
            return;
        }
        if ($writes === [] || $otherChecks !== [] || ($settings === [] && $this->usesOwnUser($facts))) {
            return;
        }
        $writes = $settings ?: $writes;
        $this->add(
            'missing-capability',
            Finding::MEDIUM,
            Finding::SUSPECTED,
            $row->entry->units[0],
            $row->entry->line(),
            "Everybody with a login can change {$writes[0]->detail} with {$row->entry->name}. No capability is checked",
            $row->entry->name,
            'Check a capability in the context of the object, or limit the change to rows of the person.',
            [new Step("{$writes[0]->detail} is changed", $writes[0]->unit->file->path, $writes[0]->line)]
        );
    }

    /**
     * Rows of the person who asks need no capability. Noting who made a change does not make it a row of that person.
     */
    private function usesOwnUser(Facts $facts): bool
    {
        foreach ($facts->units as $unit) {
            $notes = $this->notesOfAuthor($unit);
            $found = $this->finder->findFirst($unit->statements, static fn(Node $n): bool => $n instanceof Expr\PropertyFetch
                && !isset($notes[spl_object_id($n)])
                && ($n->var instanceof Expr\Variable && $n->var->name === 'USER'
                // The object got the user in its constructor: $this->user->id.
                || $n->var instanceof Expr\PropertyFetch && $n->var->name instanceof Node\Identifier
                && $n->var->name->toString() === 'user' && $n->name instanceof Node\Identifier
                && $n->name->toString() === 'id'));
            if ($found !== null) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array<int, true> Places that only note who made a change, such as 'usermodified' => $USER->id.
     */
    private function notesOfAuthor(Unit $unit): array
    {
        $notes = [];
        foreach ($this->finder->find($unit->statements, static fn(Node $n): bool => true) as $node) {
            $name = null;
            $value = $node;
            if ($node instanceof Node\ArrayItem && $node->key instanceof Node\Scalar\String_) {
                [$name, $value] = [$node->key->value, $node->value];
            } elseif ($node instanceof Expr\Assign && $node->var instanceof Expr\PropertyFetch) {
                $name = $node->var->name instanceof Node\Identifier ? $node->var->name->toString() : null;
                $value = $node->expr;
            }
            if ($name !== null && preg_match(self::AUTHOR, $name) === 1) {
                foreach ($this->finder->findInstanceOf([$value], Expr\PropertyFetch::class) as $part) {
                    $notes[spl_object_id($part)] = true;
                }
            }
        }
        return $notes;
    }

    private function changes(AccessRow $row, Facts $facts): void
    {
        if (!in_array($row->login(), [AccessRow::PRESENT, AccessRow::PARTLY], true)) {
            return;
        }
        // One missing check is one finding, also when the action changes ten tables.
        $actions = [];
        foreach ($facts->changes as $change) {
            $isAction = $change['parameter'] === Facts::OPENED || preg_match(self::ACTION, $change['parameter']) === 1;
            if (!$change['near'] && ($change['deep'] || !$isAction)) {
                continue;
            }
            // Where only some ways need a login, nobody's name may be used, as on the page after a login elsewhere.
            $isAction = $isAction && $change['near'] && $row->login() === AccessRow::PRESENT;
            $actions[$change['parameter'] . ($isAction ? '' : '?')][] = $change;
        }
        // "No sesskey: the payment service sends the browser here." Somebody has thought about it.
        $isExplained = preg_match(
            '~(//|\*)[^\n]*\b(no|without|not)\b[^\n]{0,20}\b(sesskey|session key)~i',
            $this->analysis->plugin->read($row->entry->file())
        ) === 1;
        foreach ($actions as $key => $changes) {
            $isAction = !str_ends_with((string) $key, '?');
            $change = $changes[0];
            $more = array_map(
                static fn(array $c): Step => new Step("Also changes {$c['what']}", $c['unit']->file->path, $c['line']),
                array_slice($changes, 1, 9)
            );
            $isOpened = $change['parameter'] === Facts::OPENED;
            $hasSecret = $isOpened || $this->takesSecret($change['unit']);
            $this->add(
                'missing-sesskey',
                $isAction ? Finding::MEDIUM : Finding::LOW,
                $isAction && !$isExplained && !$change['posted'] && !$hasSecret ? Finding::TRACED : Finding::SUSPECTED,
                $change['unit'],
                $change['line'],
                match ($change['parameter']) {
                    Facts::OPENED => "A link to {$row->entry->name}",
                    Facts::SUBMITTED => "A form sent to {$row->entry->name}",
                    default => "A link with the parameter \"{$change['parameter']}\"",
                }
                . " changes {$change['what']} without a session key, so "
                    . "another site can start it in the name of a person",
                $row->entry->name . ' ' . $change['parameter'],
                'Call require_sesskey() before the change.',
                [new Step("Started by {$row->entry->name}", $row->entry->file(), $row->entry->line()), ...$more]
            );
        }
    }

    /**
     * Also a random text as number of the row cannot be guessed.
     */
    private function takesSecret(Unit $unit): bool
    {
        if ($this->getsToken($unit)) {
            return true;
        }
        foreach ($this->analysis->calls->calls($unit) as $call) {
            $table = $call->name === 'get_record' ? $this->analysis->code->constant($call->argument(0), $unit->class) : null;
            if (is_string($table) && ($this->schema->tables()[$table]['id'] ?? '') === 'char') {
                return true;
            }
        }
        return false;
    }

    /**
     * Links in messages carry a signature or a secret of their own instead of the session key.
     */
    private function getsToken(Unit $unit): bool
    {
        $isSecret = static fn(mixed $n): bool => $n instanceof Expr\Variable && is_string($n->name)
            && preg_match('/^(?!.*(access|api|bearer)).*(token|hmac|signature)$/i', $n->name) === 1;
        foreach ($unit->params() as $param) {
            if ($isSecret($param->var)) {
                return true;
            }
        }
        return $this->finder->findFirst($unit->statements, static fn(Node $n): bool => $n instanceof Expr\Assign
            && $isSecret($n->var) && $n->expr instanceof Expr\FuncCall && $n->expr->name instanceof Node\Name
            && in_array($n->expr->name->toLowerString(), ['optional_param', 'required_param'], true)) !== null;
    }

    /**
     * A row is loaded by an id from the request, while the check uses another parameter.
     */
    private function rows(AccessRow $row, Facts $facts): void
    {
        foreach ($row->of(Guard::TOKEN) === [] ? $facts->rows : [] as $found) {
            if (isset($facts->compared[$found['parameter']])) {
                continue;
            }
            $fields = $this->schema->tables()[$found['table']] ?? [];
            $links = array_values(array_filter(
                array_keys($fields),
                fn(string $f): bool => (preg_match(self::LINK, $f) === 1 && !preg_match('/^(uu|gu|unique|external)id$/', $f))
                    || $f === $this->analysis->plugin->name()
            ));
            $scopes = array_diff(array_keys($facts->scopes), [$found['parameter'], ...$found['without']]);
            // The access check follows from the row itself: load it, take its course, check that course.
            $isChecked = isset($facts->scopes[$found['parameter']]) && $scopes === [];
            if ($links === [] || $isChecked || $this->uses($facts->units, $links)) {
                continue;
            }
            $onlyLogin = $row->capability() === AccessRow::MISSING;
            if ($scopes === [] && !$onlyLogin) {
                continue;
            }
            $isPublic = !$found['write'] && $row->login() !== AccessRow::PRESENT
                && $this->isDeclaredPublic($row->entry->units[0]);
            $checked = $scopes === [] ? 'nothing else is checked'
                : 'the access check uses the parameter "' . reset($scopes) . '"';
            $this->add(
                'foreign-row',
                $found['write'] ? Finding::HIGH : Finding::MEDIUM,
                // Where the page also checks the row itself, only one of two ways can be wrong.
                $isPublic || isset($facts->scopes[$found['parameter']]) ? Finding::SUSPECTED : Finding::TRACED,
                $found['unit'],
                $found['line'],
                "The parameter \"{$found['parameter']}\" chooses any row of {$found['table']}, and $checked. The fields "
                    . implode(', ', array_slice($links, 0, 4)) . ' are never compared',
                $row->entry->name . ' ' . $found['table'],
                'Add the course, activity or person to the conditions of the query.',
                [new Step("Started by {$row->entry->name}", $row->entry->file(), $row->entry->line())]
            );
        }
    }

    /**
     * @param array<string, Unit> $units
     * @param string[] $fields
     */
    private function uses(array $units, array $fields): bool
    {
        foreach ($units as $unit) {
            foreach ($fields as $field) {
                if (isset($this->namesIn($unit)[$field])) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Fields that are read from objects, used as keys or named in queries.
     *
     * @return array<string, true>
     */
    private function namesIn(Unit $unit): array
    {
        if (!isset($this->names[$unit->id])) {
            $names = [];
            foreach ($this->finder->find($unit->statements, static fn(Node $n): bool => true) as $node) {
                if ($node instanceof Expr\PropertyFetch && $node->name instanceof Node\Identifier) {
                    $names[$node->name->toString()] = true;
                } elseif ($node instanceof Node\Scalar\String_ || $node instanceof Node\InterpolatedStringPart) {
                    preg_match_all('/\w+/', $node->value, $match);
                    $names += array_fill_keys($match[0], true);
                }
            }
            $this->names[$unit->id] = $names;
        }
        return $this->names[$unit->id];
    }

    /**
     * Lists of people without a look at the groups.
     */
    private function groups(AccessRow $row, Facts $facts): void
    {
        if (!$row->entry->kind->isRequest() || $facts->scopes === [] || $this->looksAtGroups($facts)) {
            return;
        }
        foreach ($facts->units as $unit) {
            // Runs later and for nobody in particular.
            if (str_starts_with($unit->file->path, 'classes/task/')) {
                continue;
            }
            foreach ($this->analysis->calls->calls($unit) as $call) {
                $list = $this->people($unit, $call);
                if ($list === null) {
                    continue;
                }
                $this->add(
                    'missing-groups',
                    Finding::MEDIUM,
                    Finding::SUSPECTED,
                    $unit,
                    $call->line(),
                    "$list of the whole course or activity, and nothing on the way looks at the group mode. With separate "
                        . 'groups, a person without moodle/site:accessallgroups may only see the own groups',
                    $list,
                    'Limit it with groups_get_activity_group() or groups_get_activity_allowed_groups(). '
                        . 'A person in no group sees nobody.',
                    [new Step("Started by {$row->entry->name}", $row->entry->file(), $row->entry->line())]
                );
            }
        }
        foreach ($facts->people as $person) {
            if ($row->capability() === AccessRow::MISSING) {
                continue;
            }
            $this->add(
                'missing-groups',
                Finding::MEDIUM,
                Finding::SUSPECTED,
                $person['unit'],
                $person['line'],
                "The parameter \"{$person['parameter']}\" chooses a person, and nothing on the way looks at the group mode. "
                    . 'With separate groups, a teacher may only open people of the own groups',
                $row->entry->name . ' ' . $person['parameter'],
                'Check the person with groups_user_groups_visible().',
                [new Step("Started by {$row->entry->name}", $row->entry->file(), $row->entry->line())]
            );
        }
    }

    private function looksAtGroups(Facts $facts): bool
    {
        foreach ($facts->units as $unit) {
            if (isset($this->namesIn($unit)['accessallgroups'])) {
                return true;
            }
            foreach ($this->analysis->calls->calls($unit) as $call) {
                if ($call->isFunction(...self::GROUP_CHECKS)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Describes a query that returns rows of more than one person.
     */
    private function people(Unit $unit, Call $call): ?string
    {
        if ($call->isFunction(...self::PEOPLE)) {
            $group = $call->argument(2);
            $isLimited = $group !== null && !($group instanceof Node\Scalar\Int_ && $group->value === 0);
            return $isLimited && str_starts_with($call->name, 'get_enrolled') ? null : "$call->name() returns people";
        }
        if (!$call->isDatabase() || !preg_match('/^(get_records|get_recordset|count_records)/', $call->name)) {
            return null;
        }
        $first = $this->analysis->code->constant($call->argument(0), $unit->class);
        if (!is_string($first)) {
            return null;
        }
        if (str_contains($first, '{')) {
            preg_match_all('/\{(\w+)\}/', $first, $match);
            $personal = array_filter($match[1], fn(string $t): bool => $this->isPersonal($t));
            $isOne = preg_match('/user(id)?\s*(=|<>|!=|IN)\s*[:?(]|u\.id\s*=\s*[:?]|groups_members/i', $first) === 1;
            $isWhole = preg_match('/\b(' . $this->places() . ')\s*(=|IN\b|\$)/i', $first) === 1;
            $isList = $personal !== [] && !$isOne && $isWhole;
            return $isList ? 'The query reads rows of people from ' . reset($personal) : null;
        }
        $conditions = $call->argument(1);
        if (!$this->isPersonal($first) || !$conditions instanceof Expr\Array_ || $conditions->items === []) {
            return null;
        }
        $isWhole = false;
        foreach ($conditions->items as $item) {
            $key = $item->key instanceof Node\Scalar\String_ ? $item->key->value : '?';
            if (preg_match('/user|person|student|learner|owner|author|^id$|attempt|uniqueid|\?/', $key)) {
                return null;
            }
            // Number 0 stands for something that all courses share.
            $isShared = $item->value instanceof Node\Scalar\Int_ && $item->value->value === 0;
            $isWhole = $isWhole || (!$isShared && preg_match('/^(' . $this->places() . ')$/i', $key) === 1);
        }
        return $isWhole ? "The query reads rows of people from $first" : null;
    }

    /**
     * Fields that hold a course or an activity, as a part of a pattern. Rows that belong to another row say little about
     * how many people they come from.
     */
    private function places(): string
    {
        $name = $this->analysis->plugin->name();
        return '(quiz|assign|assignment|forum|lesson|workshop|scorm)(id)?|course|courseid|cm?\.id|cm|cmid|'
            . 'coursemoduleid|context|contextid|instance|instanceid|activityid|' . preg_quote($name, '/') . '(id)?';
    }

    private function isPersonal(string $table): bool
    {
        return in_array($table, ['quiz_attempts', 'grade_grades', 'assign_submission', 'user_enrolments',
            'course_completions', 'course_modules_completion', 'logstore_standard_log', 'forum_posts'], true)
            || isset($this->schema->tables()[$table]['userid']) || isset($this->schema->tables()[$table]['studentid']);
    }

    /**
     * Whether nothing but settings of the person is used.
     */
    private function isPreference(AccessRow $row): bool
    {
        $used = [...$row->of(Guard::WRITE), ...$row->of(Guard::READ)];
        return array_filter($used, static fn(Guard $g): bool => !str_contains($g->detail, 'preference')) === [];
    }

    private function service(AccessRow $row, Facts $facts): void
    {
        if ($row->entry->kind !== Kind::WebService) {
            return;
        }
        $unit = $row->entry->units[0];
        $calls = [];
        foreach ($this->analysis->guards->reached($row->entry) as $reached) {
            foreach ($this->analysis->calls->calls($reached) as $call) {
                $calls[$call->name] = true;
            }
        }
        $touches = $row->of(Guard::WRITE) !== [] || $row->of(Guard::READ) !== [];
        $isAllowed = $row->capability() !== AccessRow::MISSING;
        $isOwn = $this->usesOwnUser($facts) || $this->isPreference($row);
        $public = ($row->entry->declaration['loginrequired'] ?? true) === false;
        if (!$public && array_intersect_key($calls, self::CONTEXT_CHECKS) === [] && $touches) {
            $this->add(
                'service-context',
                $isAllowed || $isOwn ? Finding::LOW : Finding::MEDIUM,
                $this->asksCoreService($unit) || $this->asksForKey(array_keys($calls))
                    || $this->readsByCode($row, $row->of(Guard::WRITE) !== [])
                    ? Finding::SUSPECTED : Finding::TRACED,
                $unit,
                $unit->line(),
                "The web service {$row->entry->name} does not call validate_context(), so " . match (true) {
                    $isAllowed => 'only a capability is checked, and not whether the course or activity is open to '
                        . 'the person',
                    $isOwn => 'a closed session or a missing consent to the policies of the site is not noticed',
                    default => 'nobody checks that the person may enter the course or activity',
                },
                $row->entry->name,
                'Call self::validate_context() with the context of the object.'
            );
        }
        if (!isset($calls['validate_parameters']) && $unit->params() !== []) {
            $this->add(
                'service-parameters',
                Finding::LOW,
                Finding::TRACED,
                $unit,
                $unit->line(),
                "The web service {$row->entry->name} uses its parameters without validate_parameters()",
                $row->entry->name,
                'Call self::validate_parameters() first.'
            );
        }
    }

    /**
     * Services of Moodle check the context themselves, so a service that hands over to one may do without.
     */
    private function asksCoreService(Unit $unit): bool
    {
        foreach ($this->analysis->calls->calls($unit) as $call) {
            $isOther = $call->node instanceof Expr\StaticCall && $call->node->class instanceof Node\Name
                && !$call->node->class->isSpecialClassName() && $call->target === null;
            $class = $isOther ? (string) $call->class : '';
            if (preg_match('/^\\\\?(core|mod|tool|gradereport)_\\w*(external|\\\\external\\\\\\w+)$/', $class) === 1) {
                return true;
            }
        }
        return false;
    }

    /**
     * Services for another program, which sends a key of its own: validate_config_key($key).
     *
     * @param array<int|string> $calls Names of called functions.
     */
    private function asksForKey(array $calls): bool
    {
        $check = '/^(valid|validate|check|verify|is_?valid)_?\w*(token|nonce|secret|key)$/i';
        return preg_grep($check, array_map(strval(...), $calls)) !== [];
    }

    /**
     * Rights can be gone when a queued task runs.
     */
    private function task(AccessRow $row): void
    {
        if ($row->entry->kind !== Kind::Adhoc || $row->of(Guard::CAPABILITY) !== [] || $row->of(Guard::VISIBLE) !== []) {
            return;
        }
        $names = [];
        foreach ($this->analysis->guards->reached($row->entry) as $unit) {
            $names += $this->namesIn($unit);
            foreach ($this->analysis->calls->calls($unit) as $call) {
                $names["$call->name()"] = true;
            }
        }
        $forPerson = isset($names['get_userid()']) || (isset($names['get_custom_data()']) && isset($names['userid']));
        $sends = isset($names['message_send()']) || isset($names['email_to_user()']);
        if ($forPerson && $sends && !isset($names['is_enrolled()'])) {
            $this->add(
                'task-recheck',
                Finding::LOW,
                Finding::SUSPECTED,
                $row->entry->units[0],
                $row->entry->line(),
                "The task {$row->entry->name} sends data to a person without checking again that the person "
                    . 'still has the right',
                $row->entry->name,
                'Check capability and enrolment of the person when the task runs.'
            );
        }
    }

    private function hiddenGrades(AccessRow $row, Facts $facts): void
    {
        if (!$row->entry->kind->isRequest()) {
            return;
        }
        $hit = null;
        foreach ($facts->units as $unit) {
            $names = $this->namesIn($unit);
            if (isset($names['hidden']) || isset($names['viewhidden']) || isset($names['viewall'])) {
                return;
            }
            foreach ($this->analysis->calls->calls($unit) as $call) {
                if ($call->name === 'is_hidden') {
                    return;
                }
                if ($call->isFunction('grade_get_grades') || ($call->class === 'grade_grade' && $call->name === 'fetch')) {
                    $hit ??= [$unit, $call->line()];
                }
            }
            if (isset($names['grade_grades']) && isset($names['finalgrade'])) {
                $hit ??= [$unit, $unit->line()];
            }
        }
        if ($hit !== null) {
            $this->add(
                'hidden-grade',
                Finding::MEDIUM,
                Finding::SUSPECTED,
                $hit[0],
                $hit[1],
                "{$row->entry->name} uses grades of the gradebook and never looks whether they are hidden",
                'grades',
                'Ask grade_grade::is_hidden(), or moodle/grade:viewhidden for teachers.'
            );
        }
    }
}
