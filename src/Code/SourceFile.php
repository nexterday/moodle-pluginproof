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
 * A parsed PHP file.
 */
final class SourceFile
{
    /**
     * @param string $path Path relative to the plugin.
     * @param Node\Stmt[] $statements
     */
    public function __construct(
        public readonly string $path,
        public readonly string $code,
        public readonly array $statements,
    ) {
    }

    public function line(int $number): string
    {
        return trim(explode("\n", $this->code)[$number - 1] ?? '');
    }
}
