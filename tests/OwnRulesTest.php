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
use PluginProof\Cli\Application;
use PluginProof\Finding\Finding;
use PluginProof\Plugin\PluginFinder;
use PluginProof\Rule\OwnRules;
use PluginProof\Scan;

final class OwnRulesTest extends TestCase
{
    private const GATES = __DIR__ . '/fixtures/local_gates';

    /** @var string[] */
    private array $files = [];

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            unlink($file);
        }
    }

    private function file(string $text): string
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'pluginproof');
        file_put_contents($file, $text);
        return $this->files[] = $file;
    }

    /**
     * @return Finding[]
     */
    private function findings(string $yaml): array
    {
        $plugin = PluginFinder::find(self::GATES)[0];
        $own = OwnRules::load($this->file($yaml));
        $ids = array_keys($own->titles());
        return array_values(array_filter(
            (new Scan($plugin, null, $own))->findings,
            static fn(Finding $finding): bool => in_array($finding->rule, $ids, true)
        ));
    }

    public function testCallWithText(): void
    {
        $rule = "rules:\n  - {id: my-delete, title: Deletes, call: '->delete_records', "
            . "argument: 1, contains: gates_entry}\n";
        self::assertContains('token.php', array_map(static fn(Finding $f): string => $f->file, $this->findings($rule)));
        self::assertSame([], $this->findings(str_replace('gates_entry', 'other_table', $rule)));
    }

    public function testUnlessLeavesOutCheckedCode(): void
    {
        $rule = "rules:\n  - {id: my-delete, title: Deletes, call: '->delete_records', "
            . "unless: [confirm_sesskey, require_sesskey]}\n";
        $files = array_map(static fn(Finding $f): string => $f->file, $this->findings($rule));
        self::assertNotContains('token.php', $files);
    }

    public function testKindOfEntryPoint(): void
    {
        $rule = "rules:\n  - {id: my-read, title: Reads, call: '->get_record', in: [task]}\n";
        foreach ($this->findings($rule) as $finding) {
            self::assertStringStartsWith('classes/', $finding->file);
        }
        self::assertNotSame([], $this->findings(str_replace('task', 'page', $rule)));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function mistakes(): array
    {
        return [
            'no list' => ['a: b', 'the list "rules" is missing'],
            'typing error' => ['rules: [{id: my-a, title: A, call: b, unles: []}]', 'unknown field unles'],
            'no call' => ['rules: [{id: my-a, title: A}]', 'the field call is missing'],
            'taken name' => ['rules: [{id: xss-html, title: A, call: b}]', 'the id must be new'],
            'half an argument' => ['rules: [{id: my-a, title: A, call: b, argument: 1}]', 'belong together'],
            'object' => ["rules:\n  - !php/object 'O:8:\"stdClass\":0:{}'\n", 'not a list of fields'],
        ];
    }

    #[DataProvider('mistakes')]
    public function testMistakesAreNamed(string $yaml, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);
        OwnRules::load($this->file($yaml));
    }

    /**
     * @param string[] $arguments
     * @return array{int, string}
     */
    private function call(array $arguments): array
    {
        $output = fopen('php://memory', 'w+');
        $errors = fopen('php://memory', 'w+');
        self::assertIsResource($output);
        self::assertIsResource($errors);
        $code = (new Application($output, $errors))->run($arguments);
        rewind($output);
        return [$code, (string) stream_get_contents($output)];
    }

    public function testAMadeRuleFindsItsOrigin(): void
    {
        [$code, $yaml] = $this->call(['make-rule', self::GATES, '--finding=row.php:6']);
        self::assertSame(0, $code, $yaml);
        $files = array_map(static fn(Finding $f): string => $f->file, $this->findings($yaml));
        self::assertContains('row.php', $files);
    }

    public function testTheBadgeHasNoGrade(): void
    {
        $file = $this->file('');
        $event = getenv('GITHUB_EVENT_NAME');
        putenv('GITHUB_EVENT_NAME=push');
        $this->call(['scan', self::GATES, "--badge=$file"]);
        self::assertMatchesRegularExpression('/"message": "\d+ open findings"/', (string) file_get_contents($file));
        file_put_contents($file, 'old');
        putenv('GITHUB_EVENT_NAME=pull_request');
        $this->call(['scan', self::GATES, "--badge=$file"]);
        self::assertSame('old', file_get_contents($file));
        putenv($event === false ? 'GITHUB_EVENT_NAME' : "GITHUB_EVENT_NAME=$event");
    }
}
