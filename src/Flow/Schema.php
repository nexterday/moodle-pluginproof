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
 * Tables of the plugin and the types of their fields.
 */
final class Schema
{
    /** Names of fields that hold text written by people, for tables that are not described here. */
    private const FREE_TEXT = ['name', 'fullname', 'shortname', 'firstname', 'lastname', 'middlename', 'alternatename',
        'firstnamephonetic', 'lastnamephonetic', 'idnumber', 'intro', 'summary', 'description', 'content', 'message',
        'fullmessage', 'smallmessage', 'subject', 'title', 'feedback', 'text', 'questiontext', 'generalfeedback',
        'answer', 'department', 'institution', 'address', 'city', 'comment', 'response', 'responsesummary',
        'rightanswer', 'questionsummary', 'sectionname', 'coursename', 'username', 'label', 'note', 'notes'];

    private const PERSON = ['firstname', 'lastname', 'middlename', 'alternatename', 'firstnamephonetic',
        'lastnamephonetic', 'department', 'institution', 'city', 'address', 'username'];

    /** @var array<string, array<string, string>> Types by table and field. */
    private array $tables = [];

    public function __construct(Plugin $plugin)
    {
        $source = $plugin->read('db/install.xml');
        if ($source === '') {
            return;
        }
        $before = libxml_use_internal_errors(true);
        $xml = simplexml_load_string($source, \SimpleXMLElement::class, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($before);
        if ($xml === false) {
            return;
        }
        foreach ($xml->xpath('//TABLE') ?: [] as $table) {
            $name = (string) $table['NAME'];
            foreach ($table->xpath('FIELDS/FIELD') ?: [] as $field) {
                $type = strtolower((string) $field['TYPE']);
                // A number with one digit is an option such as "append the userid", and never an id.
                $isShort = $type === 'int' && (string) $field['LENGTH'] !== '' && (int) $field['LENGTH'] < 5;
                $this->tables[$name][(string) $field['NAME']] = $isShort ? 'flag' : $type;
            }
        }
    }

    /**
     * @return array<string, array<string, string>>
     */
    public function tables(): array
    {
        return $this->tables;
    }

    public function owns(string $table): bool
    {
        return isset($this->tables[$table]);
    }

    /**
     * Whether a field can hold free text. Null when nothing is known.
     */
    public function isText(?string $table, string $field): ?bool
    {
        $type = $table === null ? null : ($this->tables[$table][$field] ?? null);
        if ($type !== null) {
            return in_array($type, ['char', 'text'], true);
        }
        if (preg_match('/^(id|time\w*|\w*id|visible|sortorder|\w*count|grade|format|\w*format)$/', $field)) {
            return $field === 'idnumber' ? true : false;
        }
        return in_array($field, self::FREE_TEXT, true) ? true : null;
    }

    public static function isPerson(string $field): bool
    {
        return in_array($field, self::PERSON, true);
    }
}
