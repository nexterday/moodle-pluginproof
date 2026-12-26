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
use PluginProof\Finding\Finding;
use PluginProof\Plugin\PluginFinder;
use PluginProof\Scan;

final class MarkedFaultsTest extends TestCase
{
    /**
     * @return array<string, array{string}>
     */
    public static function examples(): array
    {
        return ['escaping' => ['local_leaky'], 'access' => ['local_gates'], 'records' => ['local_records'],
            'questions' => ['qtype_leaky']];
    }

    /**
     * Each line of an example with a fault says so in a comment. Nothing else may be reported.
     */
    #[DataProvider('examples')]
    public function testReportsTheMarkedLinesAndNoOthers(string $name): void
    {
        $root = __DIR__ . '/fixtures/' . $name;
        $plugin = PluginFinder::find($root)[0];
        $expected = [];
        foreach (['php', 'mustache', 'js', 'xml'] as $extension) {
            foreach ($plugin->files($extension) as $path) {
                foreach (file("$root/$path") ?: [] as $number => $line) {
                    preg_match_all('/BAD ([a-z-]+)/', $line, $match);
                    foreach ($match[1] as $rule) {
                        $expected[] = "$path:" . ($number + 1) . " $rule";
                    }
                }
            }
        }
        $actual = array_values(array_unique(array_map(
            static fn(Finding $finding): string => "$finding->file:$finding->line $finding->rule",
            (new Scan($plugin))->findings
        )));
        sort($expected);
        sort($actual);
        self::assertNotEmpty($expected);
        self::assertSame($expected, $actual);
    }

    /**
     * The code shows that somebody has thought about it, so a person has to judge.
     */
    public function testCodeThatIsExplainedIsOnlySuspected(): void
    {
        $levels = [];
        foreach ((new Scan(PluginFinder::find(__DIR__ . '/fixtures/local_gates')[0]))->findings as $finding) {
            $levels["$finding->file $finding->rule"][] = $finding->level;
        }
        self::assertSame(['suspected'], $levels['public.php missing-login']);
        self::assertSame(['traced'], $levels['open.php missing-login']);
        self::assertSame(['suspected'], $levels['visible.php foreign-row']);
        self::assertSame(['suspected'], $levels['service.php missing-sesskey']);
        self::assertSame(['suspected'], $levels['posted.php missing-sesskey']);
        self::assertSame(['suspected'], $levels['client.php open-redirect']);
        self::assertSame(['traced', 'suspected'], $levels['valid.php xss-html']);
        self::assertSame(['traced', 'suspected'], $levels['keyed.php xss-html']);
        self::assertSame(['suspected', 'traced'], $levels['keyed.php open-redirect']);
        self::assertSame(['suspected'], $levels['link.php missing-sesskey']);
        self::assertSame(['suspected'], $levels['form.php xss-html']);
        self::assertSame(['traced'], $levels['colour.php xss-html']);
        self::assertSame(['traced'], $levels['othertoken.php missing-sesskey']);
        self::assertSame(['traced'], $levels['classes/external/loose.php service-context']);
        self::assertSame(['suspected'], $levels['classes/external/handed.php service-context']);
        self::assertSame(['suspected'], $levels['verify.php missing-login']);
        self::assertSame(['suspected'], $levels['tabs.php missing-login']);
        self::assertSame(['suspected'], $levels['server.php xss-html']);
        self::assertSame(['suspected', 'suspected'], $levels['known.php xss-html']);
        self::assertSame(['traced'], $levels['csv.php xss-html']);
        self::assertSame(['traced', 'suspected'], $levels['file.php unsafe-path']);
        self::assertSame(['traced'], $levels['byhandbad.php missing-sesskey']);
        self::assertSame(['suspected'], $levels['chunk.php missing-sesskey']);
        self::assertSame(['traced', 'suspected', 'traced'], $levels['cleaned.php xss-html']);
    }
}
