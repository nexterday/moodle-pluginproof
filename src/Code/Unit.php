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
 * A piece of code that runs as a whole: a function, a method, or the statements of a file outside of functions.
 */
final class Unit
{
    /**
     * @param string $id Unique name: "file:view.php", "function:forum_view" or "method:mod_x\y::z".
     * @param Node\Stmt[] $statements
     */
    public function __construct(
        public readonly string $id,
        public readonly SourceFile $file,
        public readonly array $statements,
        public readonly ?Node\FunctionLike $node = null,
        public readonly ?ClassInfo $class = null,
    ) {
    }

    public function label(): string
    {
        return $this->node === null ? $this->file->path : substr($this->id, strpos($this->id, ':') + 1) . '()';
    }

    public function line(): int
    {
        return $this->node === null ? 1 : $this->node->getStartLine();
    }

    /**
     * @return array<int, Node\Param>
     */
    public function params(): array
    {
        return $this->node === null ? [] : array_values($this->node->getParams());
    }
}
