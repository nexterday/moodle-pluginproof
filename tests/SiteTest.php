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
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use PluginProof\Cli\Application;

/**
 * Runs a plugin with known faults on a real site. Needs Docker and a git checkout of Moodle:
 * PLUGINPROOF_MOODLE=/path/to/moodle vendor/bin/phpunit --group site
 * PLUGINPROOF_DATABASE=mariadb uses another database than PostgreSQL.
 */
#[Group('site')]
final class SiteTest extends TestCase
{
    /**
     * @return array<string, array{string, string[]}>
     */
    public static function commands(): array
    {
        return [
            'prove' => ['prove', [
                'leak proven any.php',
                'leak proven classes/task/digest.php',
                'leak proven classes/task/remind.php',
                'live-markup proven later.php',
                'live-markup proven live.php',
                'missing-backup proven db/install.xml',
                'privacy-delete proven db/install.xml',
                'privacy-export suspected db/install.xml',
            ]],
            'guards' => ['guards', [
                'untested-guard proven any.php',
                'untested-guard proven classes/gate.php',
            ]],
        ];
    }

    /**
     * @param string[] $expected
     */
    #[DataProvider('commands')]
    public function testKnownFaultsAndNothingElse(string $command, array $expected): void
    {
        $moodle = getenv('PLUGINPROOF_MOODLE');
        if ($moodle === false) {
            self::markTestSkipped('PLUGINPROOF_MOODLE names no Moodle');
        }
        $output = fopen('php://memory', 'w+');
        self::assertIsResource($output);
        $errors = fopen('php://memory', 'w+');
        self::assertIsResource($errors);
        $code = (new Application($output, $errors))->run(
            [$command, __DIR__ . '/fixtures/local_ppdemo', "--moodle=$moodle", '--format=json',
                '--database=' . (getenv('PLUGINPROOF_DATABASE') ?: 'pgsql')]
        );
        rewind($output);
        rewind($errors);
        self::assertSame(1, $code, (string) stream_get_contents($errors));
        $text = (string) stream_get_contents($output);
        $found = [];
        foreach (json_decode($text, true)['findings'] as $finding) {
            $found[] = "$finding[rule] $finding[level] $finding[file]";
        }
        sort($found);
        self::assertSame($expected, array_values(array_unique($found)), $text);
        self::assertStringNotContainsString('refused every request', $text);
    }
}
