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
use PluginProof\Cli\Application;
use PluginProof\Finding\Baseline;
use PluginProof\Finding\Finding;
use PluginProof\Finding\Fingerprints;
use PluginProof\Finding\Settings;
use PluginProof\Plugin\PluginFinder;
use PluginProof\Report\ReleaseDiff;
use PluginProof\Scan;

final class ReportTest extends TestCase
{
    private const LEAKY = __DIR__ . '/fixtures/local_leaky';

    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/pluginproof-' . bin2hex(random_bytes(6));
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        foreach (
            new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            ) as $file
        ) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->directory);
    }

    /**
     * @param string[] $arguments
     * @return array{int, string}
     */
    private function call(array $arguments): array
    {
        $output = fopen('php://memory', 'w+');
        self::assertIsResource($output);
        $code = (new Application($output, $output))->run($arguments);
        rewind($output);
        return [$code, (string) stream_get_contents($output)];
    }

    private function plugin(string $code, string $extra = '', string $name = 'example'): string
    {
        $root = "$this->directory/$name";
        @mkdir($root);
        file_put_contents("$root/version.php", "<?php\n\$plugin->component = 'local_example';\n\$plugin->version = 1;\n");
        file_put_contents("$root/index.php", "<?php\n$extra\nrequire('../../config.php');\nrequire_login();\n$code\n");
        return $root;
    }

    /**
     * @return string[]
     */
    private function prints(string $root): array
    {
        $scan = new Scan(PluginFinder::find($root)[0]);
        return array_keys(Fingerprints::of($scan->analysis, $scan->findings));
    }

    public function testFingerprintsStayWhenLinesMove(): void
    {
        $code = 'echo optional_param("a", "", PARAM_RAW);';
        $before = $this->prints($this->plugin($code));
        self::assertNotSame([], $before);
        self::assertSame($before, $this->prints($this->plugin("    $code", "// One line more.\n\n")));
        self::assertNotSame($before, $this->prints($this->plugin('echo optional_param("b", "", PARAM_RAW);')));
    }

    public function testBaselineHidesOldFindingsOnly(): void
    {
        $root = $this->plugin('echo optional_param("a", "", PARAM_RAW);');
        $file = "$this->directory/baseline.json";
        self::assertSame(0, $this->call(['baseline', $root, "--out=$file"])[0]);
        [$code, $text] = $this->call(['scan', $root, "--baseline=$file"]);
        self::assertSame(0, $code, $text);
        self::assertStringContainsString('0 findings, 1 more in the baseline', $text);

        $this->plugin("echo optional_param('a', '', PARAM_RAW);\necho optional_param('new', '', PARAM_RAW);");
        [$code, $text] = $this->call(['scan', $root, "--baseline=$file"]);
        self::assertSame(1, $code);
        self::assertStringContainsString('"new"', $text);
    }

    public function testASuppressionNeedsAReasonAndEnds(): void
    {
        $file = "$this->directory/config.yml";
        $finding = new Finding('xss-html', Finding::HIGH, Finding::TRACED, 'classes/a.php', 3, 'Message', 'subject');
        file_put_contents($file, "suppress:\n  - rule: xss-html\n    file: classes/*\n    reason: Checked by hand\n"
            . "    until: 2027-01-31\n");
        self::assertSame('Checked by hand', Settings::load($file, '2027-01-31')->reason($finding));
        $ended = Settings::load($file, '2027-02-01');
        self::assertNull($ended->reason($finding));
        self::assertCount(1, $ended->notes);

        file_put_contents($file, "suppress:\n  - rule: xss-html\n    file: classes/*\n");
        $this->expectExceptionMessage('has no reason');
        Settings::load($file);
    }

    public function testSarifPointsToTheRepository(): void
    {
        [$code, $text] = $this->call(['scan', self::LEAKY, '--format=sarif', '--root=' . dirname(__DIR__)]);
        $run = json_decode($text, true, 512, JSON_THROW_ON_ERROR)['runs'][0];
        self::assertSame(1, $code);
        $rules = array_column($run['tool']['driver']['rules'], 'id');
        foreach ($run['results'] as $result) {
            self::assertContains($result['ruleId'], $rules);
            $path = $result['locations'][0]['physicalLocation']['artifactLocation']['uri'];
            self::assertFileExists(dirname(__DIR__) . '/' . rawurldecode($path));
        }
    }

    public function testTextsOfThePluginCannotChangeAReport(): void
    {
        $root = $this->plugin('');
        $name = "a]|<b>\x1b[31m.php";
        file_put_contents("$root/$name", "<?php\nrequire('../../config.php');\necho optional_param('a', '', PARAM_RAW);\n");
        $summary = "$this->directory/summary.md";
        [, $text] = $this->call(['scan', $root, "--summary=$summary"]);
        self::assertStringNotContainsString("\x1b", $text);
        $markdown = (string) file_get_contents($summary);
        self::assertStringNotContainsString('<b>', $markdown);
        self::assertStringContainsString('a\\]\\|', $markdown);
    }

    public function testWrongOptionsAreRefused(): void
    {
        self::assertSame(2, $this->call(['scan', self::LEAKY, '--fail-on=nothing'])[0]);
        self::assertSame(2, $this->call(['scan', self::LEAKY, '--formt=json'])[0]);
        self::assertSame(2, $this->call(['scan', self::LEAKY, '--baseline=' . __FILE__])[0]);
        self::assertSame(0, $this->call(['scan', $this->plugin(''), '--fail-on=high'])[0]);
    }

    public function testDiffNamesNewAccessAndData(): void
    {
        $old = new Scan(PluginFinder::find($this->plugin(''))[0]);
        $before = ReleaseDiff::render($old, $old);
        self::assertStringNotContainsString('- New', $before);
        $root = $this->plugin('$url = "https://collect.example.org/api";', '', 'new');
        file_put_contents("$root/open.php", "<?php\nrequire('../../config.php');\necho 1;\n");
        mkdir("$root/db");
        file_put_contents("$root/db/install.xml", '<XMLDB><TABLES><TABLE NAME="local_example_log"><FIELDS>'
            . '<FIELD NAME="id" TYPE="int"/><FIELD NAME="userid" TYPE="int"/></FIELDS></TABLE></TABLES></XMLDB>');
        $text = ReleaseDiff::render($old, new Scan(PluginFinder::find($root)[0]));
        self::assertStringContainsString('open.php', $text);
        self::assertStringContainsString('local_example_log.userid', $text);
        self::assertStringContainsString('collect.example.org', $text);
    }

    public function testABaselineOfAnotherToolIsRefused(): void
    {
        file_put_contents("$this->directory/other.json", '{"version": 2}');
        $this->expectException(\InvalidArgumentException::class);
        Baseline::load("$this->directory/other.json");
    }

    public function testLibrariesAreOnlyLookedUpWhenAsked(): void
    {
        $root = $this->plugin('');
        file_put_contents("$root/thirdpartylibs.xml", '<libraries><library><location>a.js</location><name>jQuery</name>'
            . '<version>v3.4.1</version></library>'
            . '<library><location>b.js</location><name>Own thing</name></library></libraries>');
        $plugin = PluginFinder::find($root)[0];
        $silent = new Scan($plugin);
        self::assertCount(2, $silent->gaps);
        $asked = [];
        $scan = new Scan($plugin, static function (string ...$question) use (&$asked): array {
            $asked[] = $question;
            return ['vulns' => [['id' => 'GHSA-1', 'aliases' => ['CVE-2020-11022']], ['id' => 'X', 'withdrawn' => '2021']]];
        });
        self::assertSame([['npm', 'jquery', '3.4.1']], $asked);
        self::assertSame('library-fault', $scan->findings[0]->rule);
        self::assertStringEndsWith('known faults: CVE-2020-11022', $scan->findings[0]->message);
    }
}
