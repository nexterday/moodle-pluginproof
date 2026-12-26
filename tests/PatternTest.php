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

namespace PluginProof\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use PluginProof\Flow\Interpreter;

final class PatternTest extends TestCase
{
    /**
     * @return array<string, array{string, bool}>
     */
    public static function patterns(): array
    {
        return [
            'letters' => ['/^[a-z0-9_-]+$/i', true],
            'number of characters' => ['~^\d{4}-\d\d$~', true],
            'not from the start' => ['/[a-z]+$/', false],
            'not to the end' => ['/^[a-z]+/', false],
            'any character' => ['/^a.*$/', false],
            'everything except' => ['/^[^a]+$/', false],
            'allows a quotation mark' => ['/^[a-z"]+$/', false],
            'no whitespace' => ['/^\S+$/', false],
            'one side open' => ['/^a|b$/', false],
        ];
    }

    #[DataProvider('patterns')]
    public function testStrictPatterns(string $pattern, bool $strict): void
    {
        self::assertSame($strict, Interpreter::isStrict($pattern));
    }
}
