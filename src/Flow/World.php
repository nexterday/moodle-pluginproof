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

use PluginProof\Plugin\Plugin;

/**
 * Where text of people comes from: requests, tables, and the objects of Moodle.
 */
final class World
{
    private const COURSE_NAMES = ['course', 'site', 'courselistelement', 'coursecontext'];

    /** Classes of objects with names given by a person. */
    private const RECORDS = ['course', 'stdclass', 'cm_info', 'section_info', 'core_course_list_element',
        'core_course_category'];

    /** Names of variables that hold a record with a name given by a person. */
    private const NAMED = '/^(cm|cminfo|mod|module|group|grouping|cohort|category|cat|assign|quiz|forum|book|page|lesson|'
        . 'activity|instance|section|sectioninfo|question|q|badge|tag|scale|outcome|competency|framework|file|item|'
        . 'gradeitem|calendar|event|discussion|post|chapter|glossary|entry|board|role)$/i';

    /** @var array<string, string>|null English texts of the plugin. */
    private ?array $texts = null;

    public function __construct(
        public readonly Schema $schema,
        public readonly Storage $storage,
        private readonly Plugin $plugin
    ) {
    }

    /**
     * What a question or a behaviour accepts as answer: true for any text, null when its name is not found, and false
     * for numbers and for values that only the question itself writes.
     */
    public function takesAnyAnswer(string $name): ?bool
    {
        $code = $this->plugin->read('question.php') . $this->plugin->read('behaviour.php');
        if (str_starts_with($name, '_') || !preg_match('/PARAM_RAW|RAW_FILES|PARAM_CLEANHTML/', $code)) {
            return false;
        }
        $pattern = '/[\'"]' . preg_quote($name, '/') . '[\'"]\s*(?:\]\s*=|=>)\s*[\w:\\\\]*?(PARAM_\w+|RAW_FILES)/';
        $type = $name !== '' && preg_match($pattern, $code, $match) ? $match[1] : null;
        return $type === null ? null : in_array($type, ['PARAM_RAW', 'PARAM_RAW_TRIMMED', 'RAW_FILES'], true);
    }

    /**
     * Names of the values that an English text of the plugin prints, or null for texts of others.
     *
     * @return string[]|null
     */
    public function placeholders(string $key, string $component): ?array
    {
        $name = $this->plugin->type() === 'mod' ? $this->plugin->name() : $this->plugin->component;
        if (!in_array($component, [$name, $this->plugin->component], true)) {
            return null;
        }
        if ($this->texts === null) {
            $code = $this->plugin->read("lang/en/$name.php");
            preg_match_all('/^\$string\[[\'"]([^\'"]+)[\'"]\]\s*=(.*?);\s*$/ms', $code, $match);
            $this->texts = array_combine($match[1], $match[2]);
        }
        if (!isset($this->texts[$key])) {
            return null;
        }
        preg_match_all('/\{\$a->(\w+)\}/', $this->texts[$key], $match);
        return $match[1];
    }

    public function global(string $name, string $file, int $line): Value
    {
        switch ($name) {
            case '_GET':
            case '_POST':
            case '_REQUEST':
            case '_COOKIE':
                // The form of the settings asks for the session key.
                $isCertain = preg_match('~admin_?setting~i', $file) !== 1;
                $origin = new Origin(Origin::REQUEST, "\$$name", $file, $line, $isCertain);
                return Value::of(Value::RAW, $origin);
            case '_SERVER':
                return Value::object('server');
            case 'USER':
                return Value::object('person');
            case 'COURSE':
            case 'SITE':
                return Value::object('course');
            case 'DB':
                return Value::object('moodle_database');
            case 'OUTPUT':
                return Value::object('core_renderer');
            case 'PAGE':
                return Value::object('moodle_page');
            case 'CFG':
                return Value::object('settings');
            case 'mform':
                return Value::object('moodlequickform');
            default:
                return Value::unknown();
        }
    }

    /**
     * What a field of a table holds.
     */
    public function column(string $table, string $field, string $file, int $line): Value
    {
        $isText = $this->schema->isText($table, $field);
        if ($isText === false) {
            return Value::safe();
        }
        if ($isText === null) {
            return Value::unknown();
        }
        if ($table === 'user' || (!$this->schema->owns($table) && Schema::isPerson($field))) {
            return Value::of(Value::RAW, new Origin(Origin::PERSON, 'The name of a user', $file, $line));
        }
        $text = "The field $field of the table $table";
        if (!$this->schema->owns($table)) {
            $isShort = $table === 'course' && in_array($field, ['fullname', 'shortname'], true);
            $category = $isShort ? Origin::CLEANED : Origin::RECORD;
            return Value::of(Value::RAW, new Origin($category, $text, $file, $line, $table === 'course'));
        }
        $written = $this->storage->read($table, $field);
        if ($written === null) {
            return Value::of(Value::RAW, new Origin(Origin::RECORD, $text, $file, $line, false));
        }
        if ($written->json !== null && $written->states === []) {
            return $written;
        }
        $result = new Value();
        $result->constants = $written->constants;
        $result->json = $written->json;
        foreach ($written->states as $state => $origin) {
            if ($state === Value::UNKNOWN) {
                if (count($written->states) === 1) {
                    $result->states[Value::RAW] = new Origin(Origin::RECORD, $text, $file, $line, false);
                }
                continue;
            }
            $result->states[$state] = new Origin(
                in_array($origin->category, [Origin::PERSON, Origin::CLEANED], true) ? $origin->category : Origin::RECORD,
                $text,
                $file,
                $line,
                $origin->certain,
                [new Step("$origin->text is stored there", $origin->file, $origin->line)]
            );
        }
        return $result;
    }

    /**
     * Properties of objects that do not belong to the plugin.
     */
    public function knownObject(Value $value, string $holder, string $name, string $file, int $line): ?Value
    {
        $class = $value->class;
        if ($class === 'server') {
            return in_array($name, ['REMOTE_ADDR', 'REQUEST_METHOD', 'SERVER_NAME', 'REQUEST_TIME', 'HTTPS', 'argv',
                'argc'], true)
                ? Value::safe()
                // No link can set the other headers in the browser of somebody else, and browsers write "<" and
                // quotation marks in addresses as %3C and %22.
                : Value::of(Value::RAW, new Origin(
                    Origin::REQUEST,
                    "\$_SERVER['$name']",
                    $file,
                    $line,
                    !in_array($name, ['QUERY_STRING', 'REQUEST_URI'], true)
                        && !str_starts_with($name, 'HTTP_')
                ));
        }
        if ($class === 'settings') {
            return Value::safe();
        }
        if ($class === 'person' || ($value->isUnknown() && in_array($name, ['firstname', 'lastname'], true))) {
            return Schema::isPerson($name)
                ? Value::of(Value::RAW, new Origin(Origin::PERSON, 'The name of a user', $file, $line))
                : ($this->schema->isText(null, $name) === false ? Value::safe() : Value::unknown());
        }
        if (
            $class !== null && !in_array($class, self::RECORDS, true)
        ) {
            return null;
        }
        if ($class === null && !$value->isUnknown()) {
            return null;
        }
        if ($this->schema->isText(null, $name) === false) {
            return Value::safe();
        }
        $course = $class === 'course' || in_array(strtolower($holder), self::COURSE_NAMES, true);
        $isShort = in_array($name, ['fullname', 'shortname'], true);
        $names = $course ? ['fullname', 'shortname', 'summary', 'idnumber'] : ['fullname', 'shortname'];
        if (in_array($name, $names, true)) {
            $category = $isShort ? Origin::CLEANED : Origin::RECORD;
            return Value::of(Value::RAW, new Origin($category, "The $name of a course", $file, $line));
        }
        $isNamed = in_array($class, ['cm_info', 'section_info', 'core_course_category'], true)
            || preg_match(self::NAMED, $holder) === 1;
        if ($isNamed && in_array($name, ['name', 'intro', 'summary', 'questiontext', 'message', 'subject'], true)) {
            $what = strtolower($holder) === '' ? 'record' : strtolower($holder);
            // The forms of Moodle strip tags from the names of groups, activities, questions and so on.
            $category = $name === 'name' ? Origin::CLEANED : Origin::RECORD;
            return Value::of(Value::RAW, new Origin($category, "The $name of a $what", $file, $line));
        }
        return null;
    }
}
