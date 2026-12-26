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
use PluginProof\Analysis;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Flow\Interpreter;
use PluginProof\Flow\Scanner;
use PluginProof\Plugin\PluginFinder;

final class EscapingTest extends TestCase
{
    /**
     * Each line of the example with a fault says so in a comment. Nothing else may be reported.
     */
    public function testReportsTheMarkedLinesAndNoOthers(): void
    {
        $root = __DIR__ . '/fixtures/local_leaky';
        $expected = [];
        foreach (['php', 'mustache', 'js'] as $extension) {
            foreach (PluginFinder::find($root)[0]->files($extension) as $path) {
                foreach (file("$root/$path") ?: [] as $number => $line) {
                    if (preg_match('/BAD ([a-z-]+)/', $line, $match)) {
                        $expected[] = "$path:" . ($number + 1) . " $match[1]";
                    }
                }
            }
        }
        $collector = new Collector();
        (new Scanner(new Analysis(PluginFinder::find($root)[0]), $collector))->run();
        $actual = array_values(array_unique(array_map(
            static fn(Finding $finding): string => "$finding->file:$finding->line $finding->rule",
            $collector->all()
        )));
        sort($expected);
        sort($actual);
        self::assertNotEmpty($expected);
        self::assertSame($expected, $actual);
    }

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
