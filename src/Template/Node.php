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

namespace PluginProof\Template;

/**
 * A piece of a Mustache template.
 */
final class Node
{
    public const TEXT = 'text';
    public const VARIABLE = 'variable';
    public const UNESCAPED = 'unescaped';
    public const SECTION = 'section';
    public const INVERTED = 'inverted';
    public const PARTIAL = 'partial';
    public const PARENT = 'parent';
    public const BLOCK = 'block';

    /** @var Node[] */
    public array $children = [];

    public function __construct(
        public readonly string $type,
        public readonly string $text,
        public readonly int $line,
    ) {
    }
}
