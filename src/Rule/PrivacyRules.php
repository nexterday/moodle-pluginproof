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
use PluginProof\Code\ClassInfo;
use PluginProof\Code\Unit;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Flow\Schema;

/**
 * Compares the stored personal data with the privacy provider and the backup.
 */
final class PrivacyRules
{
    private const PERSON = '/^(userid|studentid|teacherid|graderid|authorid|ownerid|reviewerid|recipientid|senderid|'
        . 'relateduserid|useridfrom|useridto|createdby|modifiedby|usermodified|userfrom|userto|\w+userid)$/';

    /** Tables of these names hold work that is done soon, not data of a course. */
    private const PASSING = '/queue|log|cache|lock|token|session|job|history|temp|tmp/';

    /** @var array<string, true>|null Texts in the classes that write the backup. */
    private ?array $saved = null;

    private readonly Schema $schema;
    private readonly NodeFinder $finder;

    public function __construct(private readonly Analysis $analysis, private readonly Collector $findings)
    {
        $this->schema = new Schema($analysis->plugin);
        $this->finder = new NodeFinder();
    }

    public function run(): void
    {
        $personal = $this->personalTables();
        $this->provider($personal);
        $this->backup($personal);
        $this->restore();
    }

    /**
     * @return array<string, string[]> Fields with the id of a person, by table.
     */
    private function personalTables(): array
    {
        $result = [];
        foreach ($this->schema->tables() as $table => $fields) {
            $people = array_values(array_filter(
                array_keys($fields),
                static fn(string $field): bool => preg_match(self::PERSON, $field) === 1 && $fields[$field] !== 'flag'
            ));
            if ($people !== []) {
                $result[$table] = $people;
            }
        }
        return $result;
    }

    private function add(
        string $rule,
        string $severity,
        string $level,
        string $file,
        int $line,
        string $message,
        string $subject,
        string $advice
    ): void {
        $this->findings->add(new Finding($rule, $severity, $level, $file, $line, $message, $subject, [], $advice));
    }

    private function lineOf(string $path, string $text): int
    {
        foreach (explode("\n", $this->analysis->plugin->read($path)) as $number => $line) {
            if (str_contains($line, $text)) {
                return $number + 1;
            }
        }
        return 1;
    }

    /**
     * @param array<string, string[]> $personal
     */
    private function provider(array $personal): void
    {
        $component = $this->analysis->plugin->component;
        $class = $this->analysis->code->classInfo("$component\\privacy\\provider");
        if ($class === null) {
            if ($personal !== [] || $this->schema->tables() !== []) {
                $this->add(
                    'privacy-provider',
                    $personal === [] ? Finding::LOW : Finding::MEDIUM,
                    Finding::TRACED,
                    'version.php',
                    1,
                    'There is no privacy provider' . ($personal === [] ? '' : ', although the table '
                        . array_key_first($personal) . ' holds personal data'),
                    'provider',
                    "Add the class $component\\privacy\\provider."
                );
            }
            return;
        }
        $methods = $this->methods($class);
        // Plugins for several versions of Moodle use the names of the legacy trait.
        if (isset($methods['_get_metadata'])) {
            $methods['get_metadata'] ??= $methods['_get_metadata'];
        }
        $this->undeclared($class, $methods['get_metadata'] ?? null);
        $isNull = (isset($methods['get_reason']) || isset($methods['_get_reason'])) && !isset($methods['get_metadata']);
        foreach ($personal as $table => $fields) {
            $line = $this->lineOf('db/install.xml', "NAME=\"$table\"");
            // A mark who changed a setting last is personal data too, but nobody loses much by it.
            $isMark = array_diff($fields, ['usermodified', 'modifiedby', 'createdby']) === [];
            if ($isNull) {
                $this->add(
                    'privacy-provider',
                    $isMark ? Finding::LOW : Finding::MEDIUM,
                    Finding::TRACED,
                    'db/install.xml',
                    $line,
                    "The privacy provider says that the plugin stores no personal data, but $table has the field "
                        . $fields[0],
                    $table,
                    'Describe, export and delete this table.'
                );
                continue;
            }
            $declared = $this->texts($methods['get_metadata'] ?? null);
            if (!$this->names($declared, $table)) {
                $this->add(
                    'privacy-metadata',
                    $isMark ? Finding::LOW : Finding::MEDIUM,
                    Finding::TRACED,
                    'db/install.xml',
                    $line,
                    "The table $table has the field $fields[0], but the privacy provider does not describe it",
                    $table,
                    'Add it with add_database_table() in get_metadata().'
                );
                continue;
            }
            foreach (['delete' => 'deletes', 'export' => 'exports'] as $start => $does) {
                $names = [];
                foreach ($methods as $name => $unit) {
                    if (str_starts_with($name, $start) || str_starts_with($name, "_$start")) {
                        $names += $this->texts($unit);
                    }
                }
                if ($names !== [] && !$this->names($names, $table) && !$isMark && !$this->isGeneric($names)) {
                    $this->add(
                        "privacy-$start",
                        $start === 'delete' ? Finding::MEDIUM : Finding::LOW,
                        Finding::SUSPECTED,
                        $class->file->path,
                        $methods['get_metadata']->line(),
                        "The privacy provider describes the table $table, but never $does it",
                        $table,
                        "Handle the table in the methods that start with $start."
                    );
                }
            }
        }
    }

    /**
     * Preferences and outside services that the provider does not mention.
     */
    private function undeclared(ClassInfo $class, ?Unit $metadata): void
    {
        $declared = $this->texts($metadata);
        $code = $this->analysis->plugin->read($class->file->path);
        $namesServices = preg_match('/add_external_location_link|link_external_location/', $code) === 1;
        $sent = false;
        foreach ($this->analysis->code->units as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                if ($call->isFunction('set_user_preference')) {
                    $name = $this->analysis->code->constant($call->argument(0), $unit->class);
                    if (is_string($name) && !isset($declared[$name])) {
                        $this->add(
                            'privacy-metadata',
                            Finding::LOW,
                            Finding::TRACED,
                            $unit->file->path,
                            $call->line(),
                            "The setting $name of a person is stored, but the privacy provider does not describe it",
                            $name,
                            'Add it with add_user_preference() in get_metadata() and export it.'
                        );
                    }
                }
                $isClient = preg_match('/(^|\\\\)(curl|http_client|client)$/i', (string) $call->class) === 1;
                $isPost = $isClient && $call->name === 'post';
                if ($isPost && !$namesServices && !$sent) {
                    $sent = true;
                    $this->add(
                        'privacy-metadata',
                        Finding::LOW,
                        Finding::SUSPECTED,
                        $unit->file->path,
                        $call->line(),
                        'Data is sent to another server, but the privacy provider names no outside service',
                        'outside service',
                        'If personal data is part of it, add add_external_location_link() in get_metadata().'
                    );
                }
            }
        }
    }

    /**
     * Whether a table is named, also in two parts such as 'local_example_' . $name.
     *
     * @param array<string, true> $words
     */
    private function names(array $words, string $table): bool
    {
        for ($end = strlen($table); $end !== false; $end = strrpos(substr($table, 0, $end), '_')) {
            if (isset($words[$end === strlen($table) ? $table : substr($table, 0, $end) . '_'])) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether tables are taken from a list that is made at run time.
     *
     * @param array<string, true> $names
     */
    private function isGeneric(array $names): bool
    {
        return isset($names['get_tables()']) || isset($names['*']);
    }

    /**
     * @return array<string, Unit>
     */
    private function methods(ClassInfo $class): array
    {
        $result = [];
        foreach ($this->analysis->code->units as $unit) {
            if ($unit->class === $class) {
                $result[substr($unit->id, (int) strrpos($unit->id, ':') + 1)] = $unit;
            }
        }
        return $result;
    }

    /**
     * All words in constant texts that a unit reaches, with constants of classes resolved.
     *
     * @param array<string, true> $seen
     * @return array<string, true>
     */
    private function texts(?Unit $unit, array &$seen = [], int $depth = 0): array
    {
        if ($unit === null || isset($seen[$unit->id]) || $depth > 8) {
            return [];
        }
        $seen[$unit->id] = true;
        $words = [];
        foreach ($this->finder->find($unit->statements, static fn(Node $n): bool => true) as $node) {
            if ($node instanceof Node\Scalar\String_ || $node instanceof Node\InterpolatedStringPart) {
                preg_match_all('/\w+/', $node->value, $match);
                $words += array_fill_keys($match[0], true);
            } elseif ($node instanceof Expr\ClassConstFetch) {
                $value = $this->analysis->code->constant($node, $unit->class);
                $values = is_array($value) ? $value : [$value];
                foreach ([...array_keys($values), ...array_values($values)] as $word) {
                    $words[is_scalar($word) ? (string) $word : ''] = true;
                }
            }
        }
        foreach ($this->analysis->calls->calls($unit) as $call) {
            $words += $this->texts($call->target, $seen, $depth + 1);
        }
        return $words;
    }

    /**
     * @param array<string, string[]> $personal
     */
    private function backup(array $personal): void
    {
        $plugin = $this->analysis->plugin;
        if (in_array($plugin->type(), ['tool', 'theme', 'auth', 'report', 'enrol', 'repository', 'filter'], true)) {
            return;
        }
        $code = '';
        foreach ($plugin->files('php') as $path) {
            if (str_starts_with($path, 'backup/')) {
                $code .= $plugin->read($path);
            }
        }
        foreach ($this->schema->tables() as $table => $fields) {
            $inCourse = isset($fields['course']) || isset($fields['courseid']) || isset($fields['cmid'])
                || ($plugin->type() === 'mod' && isset($personal[$table]));
            if (!$inCourse || preg_match(self::PASSING, $table) || preg_match('/\b' . $table . '\b/', $code)) {
                continue;
            }
            $this->add(
                'missing-backup',
                Finding::LOW,
                Finding::SUSPECTED,
                'db/install.xml',
                $this->lineOf('db/install.xml', "NAME=\"$table\""),
                "The table $table holds data of a course, but no backup contains it",
                $table,
                'Add backup and restore classes, or say in the README that this data is left out on purpose.'
            );
        }
    }

    /**
     * Ids in a backup belong to the old site. Without a mapping they point to somebody else.
     */
    private function restore(): void
    {
        foreach ($this->analysis->code->units as $unit) {
            $isStep = str_starts_with($unit->file->path, 'backup/') && $unit->class !== null
                && str_contains($unit->id, '::process_');
            if (!$isStep) {
                continue;
            }
            // Ids stay the same when a course comes back to the site that it was saved on.
            $asksForSite = static fn(Node $n): bool => $n instanceof Expr\MethodCall
                && $n->name instanceof Node\Identifier && $n->name->toLowerString() === 'is_samesite';
            $isSameSite = $this->finder->findFirst($unit->statements, $asksForSite) !== null;
            if ($isSameSite) {
                continue;
            }
            $written = $this->writtenProperties($unit);
            foreach ($this->analysis->calls->calls($unit) as $call) {
                $table = $this->analysis->code->constant($call->argument(0), $unit->class);
                $record = $call->argument(1);
                if ($call->name !== 'insert_record' || !is_string($table) || !$record instanceof Expr\Variable) {
                    continue;
                }
                foreach ($this->schema->tables()[$table] ?? [] as $field => $type) {
                    $isPerson = $type === 'int' && preg_match(self::PERSON, $field) === 1;
                    if ($isPerson && $this->isSaved($field, $unit) && !isset($written[$field]) && !isset($written['*'])) {
                        $this->add(
                            'restore-mapping',
                            Finding::MEDIUM,
                            Finding::TRACED,
                            $unit->file->path,
                            $call->line(),
                            "The field $field of $table is restored without get_mappingid(), so it can point "
                                . 'to another person',
                            "$table $field",
                            "Set it with \$this->get_mappingid('user', ...)."
                        );
                    }
                }
            }
        }
    }

    /**
     * Whether the backup contains a field. True as well when it does not name its fields one by one.
     */
    private function isSaved(string $field, Unit $step): bool
    {
        $element = $this->savedElement(substr((string) strrchr($step->id, ':'), strlen(':process_')));
        if ($element !== []) {
            return isset($element[$field]);
        }
        if ($this->saved === null) {
            $this->saved = [];
            foreach ($this->analysis->code->files as $path => $file) {
                if (preg_match('~^backup/moodle2/backup_~', $path)) {
                    foreach ($this->finder->findInstanceOf($file->statements, Node\Scalar\String_::class) as $text) {
                        $this->saved[$text->value] = true;
                    }
                }
            }
        }
        return !isset($this->saved['id']) || isset($this->saved[$field]);
    }

    /**
     * Fields of the element that a restore step reads, or nothing when it is not clear which one that is.
     *
     * @return array<string, true>
     */
    private function savedElement(string $step): array
    {
        $name = '';
        $fields = [];
        foreach ($this->analysis->code->files as $path => $file) {
            foreach (
                str_starts_with($path, 'backup/moodle2/')
                    ? $this->finder->findInstanceOf($file->statements, Expr\New_::class) : [] as $new
            ) {
                $class = $new->class instanceof Node\Name ? $new->class->toLowerString() : '';
                $arguments = array_map(static fn(Node\Arg $a): Expr => $a->value, $new->getArgs());
                $first = ($arguments[0] ?? null) instanceof Node\Scalar\String_ ? $arguments[0]->value : '';
                if ($class === 'restore_path_element' && strtolower($first) === $step) {
                    $target = ($arguments[1] ?? null) instanceof Node\Scalar\String_ ? $arguments[1]->value : '';
                    $name = substr((string) strrchr($target, '/'), 1);
                } elseif ($class === 'backup_nested_element' && ($arguments[2] ?? null) instanceof Expr\Array_) {
                    foreach ($this->finder->findInstanceOf($arguments, Node\Scalar\String_::class) as $text) {
                        $fields[$first][$text->value] = true;
                    }
                }
            }
        }
        return $fields[$name] ?? [];
    }

    /**
     * Properties that a restore step sets itself. A star stands for names that are only known at run time.
     *
     * @return array<string, true>
     */
    private function writtenProperties(Unit $unit): array
    {
        $names = [];
        foreach ($this->finder->find($unit->statements, static fn(Node $n): bool => true) as $node) {
            $target = $node instanceof Expr\Assign ? $node->var : null;
            // $record = (object) ['userid' => $userid]
            $new = $node instanceof Expr\Assign ? $node->expr : null;
            $new = $new instanceof Expr\Cast\Object_ ? $new->expr : $new;
            foreach ($new instanceof Expr\Array_ ? $new->items : [] as $item) {
                if ($item->key instanceof Node\Scalar\String_) {
                    $names[$item->key->value] = true;
                }
            }
            foreach ($node instanceof Node\Stmt\Unset_ ? $node->vars : array_filter([$target]) as $changed) {
                if ($changed instanceof Expr\PropertyFetch || $changed instanceof Expr\ArrayDimFetch) {
                    $name = $changed instanceof Expr\PropertyFetch ? $changed->name : $changed->dim;
                    $name = $name instanceof Node\Identifier ? $name->toString()
                        : ($name instanceof Node\Scalar\String_ ? $name->value : '*');
                    $names[$name] = true;
                }
            }
        }
        foreach ($this->analysis->calls->calls($unit) as $call) {
            $isOwnMethod = $call->node instanceof Expr\MethodCall && $call->node->var instanceof Expr\Variable
                && $call->node->var->name === 'this' && $call->argument(0) instanceof Expr\Variable
                && !in_array($call->name, ['set_mapping', 'apply_activity_instance', 'get_mappingid'], true);
            if ($call->target !== null || $isOwnMethod) {
                $names['*'] = true;
            }
        }
        return $names;
    }
}
