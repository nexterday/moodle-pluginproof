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

namespace PluginProof\Code;

use PhpParser\Node;

/**
 * What is known about a class, interface, trait or enumeration of the plugin.
 */
final class ClassInfo
{
    /** @var array<string, Unit> Methods by lower case name. */
    public array $methods = [];

    /** @var array<string, Node\Expr> Constants by name. */
    public array $constants = [];

    /** @var array<string, string> Class names of properties, in lower case. */
    public array $propertyTypes = [];

    /** @var array<string, Node\Expr> Default values of properties. */
    public array $propertyDefaults = [];

    /** @var array<string, bool> Properties declared as numbers or booleans. */
    public array $harmlessProperties = [];

    /** @var string[] Interfaces, in lower case. */
    public array $interfaces = [];

    /** @var string[] Traits, in lower case. */
    public array $traits = [];

    public function __construct(
        public readonly string $name,
        public readonly ?string $parent,
        public readonly Node\Stmt\ClassLike $node,
        public readonly SourceFile $file,
    ) {
    }

    public function key(): string
    {
        return strtolower($this->name);
    }
}
