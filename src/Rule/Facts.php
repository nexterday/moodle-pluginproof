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

use PluginProof\Code\Unit;

/**
 * What a request can reach at one entry point.
 */
final class Facts
{
    /** Stands for the parameter when opening the page is enough. */
    public const OPENED = '*';

    /** Stands for the parameter when any form that is sent will do. */
    public const SUBMITTED = 'submitted data';

    /** @var array<string, string> Request parameters that choose the course, activity or context that is checked. */
    public array $scopes = [];

    /** @var array<string, array{table: string, parameter: string, unit: Unit, line: int, write: bool, without: string[]}> Rows read by their id alone. */
    public array $rows = [];

    /** @var array<string, true> Parameters of rows that are also read together with what they belong to. */
    public array $compared = [];

    /** @var array<string, array{unit: Unit, line: int, what: string, parameter: string, near: bool, deep: bool, posted: bool}> Changes that a prepared link can start. */
    public array $changes = [];

    /** @var array<string, array{unit: Unit, line: int, parameter: string, checked: bool}> Redirects to an address from the request. */
    public array $redirects = [];

    /** @var array<string, array{unit: Unit, line: int, parameter: string}> People chosen by a parameter. */
    public array $people = [];

    /**
     * @var array<string, array{unit: Unit, line: int, parameter: string, what: string,
     *      prefixed: bool}> Paths with text of a request.
     */
    public array $paths = [];

    /** @var array<string, Unit> */
    public array $units = [];
}
