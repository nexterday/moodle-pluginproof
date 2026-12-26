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
use PluginProof\Entry\AccessRow;
use PluginProof\Plugin\PluginFinder;

final class EntryPointTest extends TestCase
{
    private static Analysis $analysis;

    public static function setUpBeforeClass(): void
    {
        self::$analysis = new Analysis(PluginFinder::find(__DIR__ . '/fixtures/local_sample')[0]);
    }

    private static function row(string $name): AccessRow
    {
        foreach (self::$analysis->table as $row) {
            if ($row->entry->name === $name) {
                return $row;
            }
        }
        self::fail("No entry point $name");
    }

    public function testReadsTheDetailsOfThePlugin(): void
    {
        $plugin = self::$analysis->plugin;
        self::assertSame('local_sample', $plugin->component);
        self::assertSame('1.2', $plugin->release);
        self::assertSame('third party library', $plugin->skipped()['js/lib']);
        self::assertNotContains('js/lib/evil.php', $plugin->files('php'));
    }

    public function testReportsWhatItCouldNotRead(): void
    {
        self::assertSame(['broken.php'], array_keys(self::$analysis->code->errors));
        self::assertSame(
            ['web service local_sample_gone: local_sample\external\gone::execute()'],
            self::$analysis->unresolved
        );
    }

    public function testFindsEachEntryPointOnce(): void
    {
        $names = array_map(
            static fn(AccessRow $row): string => $row->entry->kind->value . ' ' . $row->entry->name,
            self::$analysis->table
        );
        sort($names);
        self::assertSame([
            'ad-hoc task local_sample\task\late',
            'command line run.php',
            'event observer local_sample\local\access::deleted on 2 events',
            'file download local_sample_pluginfile()',
            'fragment local_sample_output_fragment_list()',
            'page admin.php',
            'page open.php',
            'page view.php',
            'web service local_sample_public',
            'web service local_sample_save',
        ], $names);
    }

    /**
     * @return array<string, array{string, string, string, string}>
     */
    public static function states(): array
    {
        return [
            'page without any check' => ['open.php', 'missing', 'missing', 'not needed'],
            'checks in a class, write in its parent' => ['view.php', 'present', 'present', 'missing'],
            'admin page with a form' => ['admin.php', 'present', 'present', 'present'],
            'command line' => ['run.php', 'not needed', 'not needed', 'not needed'],
            'web service that uses the answer' => ['local_sample_save', 'by Moodle', 'conditional', 'by Moodle'],
            'web service without login' => ['local_sample_public', 'missing', 'missing', 'not needed'],
            'file download' => ['local_sample_pluginfile()', 'missing', 'missing', 'not needed'],
        ];
    }

    #[DataProvider('states')]
    public function testStates(string $name, string $login, string $capability, string $sesskey): void
    {
        $row = self::row($name);
        self::assertSame([$login, $capability, $sesskey], [$row->login(), $row->capability(), $row->sesskey()]);
    }

    public function testEvidenceNamesThePathToTheCheck(): void
    {
        $guard = self::row('view.php')->of('capability')[0];
        self::assertSame('local/sample:view', $guard->detail);
        self::assertSame('classes/local/access.php:7', $guard->place());
        self::assertSame(['view.php', 'local_sample\local\access::for_course()'], $guard->path);
    }
}
