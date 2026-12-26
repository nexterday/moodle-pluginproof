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

/**
 * All rules with a short description.
 */
final class Catalogue
{
    public const RULES = [
        'xss-html' => 'Text of people is added to the page as HTML',
        'xss-attribute' => 'Text of people can end an attribute',
        'xss-script' => 'Text of people is written into a script',
        'xss-entity' => 'Text becomes HTML because the browser decodes it once more',
        'unsafe-link' => 'An address may start with javascript:',
        'double-escaping' => 'Text is escaped twice and shows entities',
        'sql-injection' => 'Text of a request is part of a query',
        'missing-login' => 'Data is used without a login',
        'missing-capability' => 'A change needs no capability',
        'missing-sesskey' => 'A link can start a change without a session key',
        'foreign-row' => 'An id chooses a row that is not compared with the checked course',
        'missing-groups' => 'People are listed without a look at separate groups',
        'hidden-grade' => 'Grades are used without asking whether they are hidden',
        'open-redirect' => 'A link can send people to another site',
        'service-context' => 'A web service does not check the context',
        'service-parameters' => 'A web service does not check its parameters',
        'task-recheck' => 'A queued task does not check rights again',
        'capability-risk' => 'A capability for changes names no risk',
        'unknown-capability' => 'A capability that does not exist is checked',
        'privacy-provider' => 'The privacy provider is missing or wrong',
        'privacy-metadata' => 'A table with personal data is not described',
        'privacy-delete' => 'Personal data is described, but not deleted',
        'privacy-export' => 'Personal data is described, but not exported',
        'missing-backup' => 'Data of a course is in no backup',
        'restore-mapping' => 'An id of a person is restored without mapping',
        'dangerous-call' => 'A function runs text as code',
        'unserialize' => 'Objects of any class can be created',
        'shell-command' => 'A command is put together without escaping',
        'raw-curl' => 'A request ignores the network settings of the site',
        'visible-secret' => 'A setting shows a secret as plain text',
        'secret-in-code' => 'The code contains a secret',
        'secret-in-log' => 'A secret is written to a log or to the page',
        'library-fault' => 'A library has known faults',
        'unsafe-path' => 'Text of a request is part of a file path',
        'missing-text' => 'A text of the interface is missing',
        'deprecated-core' => 'A deprecated function or class of Moodle is used',
        'removed-core' => 'A function or class is missing in a supported version of Moodle',
        'outdated-template' => 'A copied template lacks escaping that Moodle has',
        'outdated-renderer' => 'A copied method of a renderer lacks a check that Moodle has',
        'leak' => 'On the test site, a person got data of somebody else',
        'live-markup' => 'On the test site, stored markup became a part of the page',
        'untested-guard' => 'No test fails when a check is taken away',
    ];

    public static function title(string $rule): string
    {
        return self::RULES[$rule] ?? $rule;
    }
}
