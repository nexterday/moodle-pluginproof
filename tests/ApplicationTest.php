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

use PHPUnit\Framework\TestCase;

final class ApplicationTest extends TestCase
{
    /**
     * @return array{int, string, string}
     */
    private static function call(string ...$arguments): array
    {
        $process = proc_open(
            [PHP_BINARY, __DIR__ . '/../bin/pluginproof', ...array_values($arguments)],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        self::assertIsResource($process);
        $output = (string) stream_get_contents($pipes[1]);
        $errors = (string) stream_get_contents($pipes[2]);
        return [proc_close($process), $output, $errors];
    }

    public function testTableAsText(): void
    {
        [$code, $output] = self::call('table', __DIR__ . '/fixtures/local_sample');
        self::assertSame(0, $code);
        self::assertMatchesRegularExpression('/page +open\.php +NO +NO/', $output);
        self::assertStringContainsString('Not read: broken.php', $output);
    }

    public function testTableAsJson(): void
    {
        [$code, $output] = self::call('table', __DIR__ . '/fixtures/local_sample', '--format=json');
        $data = json_decode($output, true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(0, $code);
        self::assertSame('local_sample', $data[0]['component']);
        self::assertCount(10, $data[0]['entries']);
    }

    public function testMistakesEndWithCodeTwo(): void
    {
        self::assertSame(2, self::call('table')[0]);
        self::assertSame(2, self::call('table', '/does/not/exist')[0]);
        self::assertSame(2, self::call('table', __DIR__ . '/fixtures/local_sample', '--fromat=json')[0]);
        self::assertSame(2, self::call('tabel', __DIR__)[0]);
        self::assertSame(2, self::call('table', __DIR__ . '/fixtures/local_sample', '--format=xml')[0]);
        self::assertSame(2, self::call('table', __DIR__ . '/../src')[0]);
    }
}
