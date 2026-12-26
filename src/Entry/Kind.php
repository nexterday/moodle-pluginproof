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

/**
 * How code of a plugin is started from outside.
 */
enum Kind: string
{
    case Page = 'page';
    case Ajax = 'ajax script';
    case WebService = 'web service';
    case Files = 'file download';
    case Fragment = 'fragment';
    case Inplace = 'inplace edit';
    case DynamicForm = 'dynamic form';
    case DynamicTable = 'dynamic table';
    case Mobile = 'mobile view';
    case Report = 'report';
    case Task = 'scheduled task';
    case Adhoc = 'ad-hoc task';
    case Observer = 'event observer';
    case Hook = 'hook';
    case Cli = 'command line';

    /**
     * Whether a person can start it with a prepared request.
     */
    public function isRequest(): bool
    {
        return !in_array($this, [self::Task, self::Adhoc, self::Observer, self::Hook, self::Cli], true);
    }

    /**
     * Whether Moodle itself asks for the session key before the code runs.
     */
    public function sesskeyByCore(): bool
    {
        return !in_array($this, [self::Page, self::Ajax, self::Files, self::Report], true);
    }

    /**
     * Whether Moodle itself makes sure that somebody is logged in before the code runs.
     */
    public function loginByCore(): bool
    {
        return in_array($this, [self::Fragment, self::Inplace, self::DynamicForm, self::DynamicTable,
            self::Mobile, self::Report], true);
    }
}
