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

namespace PluginProof\Js;

/**
 * One way in which a name gets its value.
 */
final class Binding
{
    public const VALUE = 'value';
    public const PARAMETER = 'parameter';
    public const ELEMENT = 'element';
    public const IMPORT = 'import';

    /**
     * @param Node $node The assigned expression, the function, the list, or the import.
     * @param array<int, string|null> $path Properties taken by destructuring, null for an entry of a list.
     * @param int $index Position of the parameter.
     */
    public function __construct(
        public readonly string $kind,
        public readonly Node $node,
        public readonly array $path = [],
        public readonly int $index = 0,
        public readonly ?Node $default = null,
        public readonly string $name = '',
    ) {
    }
}
