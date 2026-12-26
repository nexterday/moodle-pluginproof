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
use PluginProof\Finding\Finding;
use PluginProof\Plugin\PluginFinder;
use PluginProof\Proof\Audience;
use PluginProof\Proof\Docker;
use PluginProof\Proof\GuardTest;
use PluginProof\Proof\LeakTest;
use PluginProof\Proof\Site;

final class ProofTest extends TestCase
{
    private const GATES = __DIR__ . '/fixtures/local_gates';

    private string $moodle;

    protected function setUp(): void
    {
        $this->moodle = sys_get_temp_dir() . '/pluginproof-' . bin2hex(random_bytes(6));
        mkdir("$this->moodle/lib", 0755, true);
        file_put_contents("$this->moodle/version.php", '<?php');
        file_put_contents("$this->moodle/lib/components.json", '{"plugintypes": {"local": "local"}}');
        exec('git -C ' . escapeshellarg($this->moodle) . ' init -q 2>&1 && git -C ' . escapeshellarg($this->moodle)
            . ' add . && git -C ' . escapeshellarg($this->moodle)
            . ' -c user.name=Test -c user.email=test@example.com -c core.hooksPath=/dev/null commit -qm Test');
    }

    protected function tearDown(): void
    {
        exec('rm -r ' . escapeshellarg($this->moodle));
    }

    /**
     * @return array<string, array{string, string, string, ?string}>
     */
    public static function views(): array
    {
        return [
            'own data' => ['personal', 'student', 'student', null],
            'without a login' => ['personal', 'student', 'visitor', Finding::PROVEN],
            'person of no course' => ['personal', 'peer', 'unenrolled', Finding::PROVEN],
            'other student' => ['personal', 'student', 'peer', Finding::SUSPECTED],
            'teacher of the course' => ['personal', 'student', 'teacher', null],
            'teacher of another course' => ['personal', 'stranger', 'teacher', Finding::PROVEN],
            'teacher of another group' => ['personal', 'student', 'groupteacher', Finding::PROVEN],
            'teacher of the group' => ['personal', 'peer', 'groupteacher', null],
            'own hidden grade' => ['hiddengrade', 'student', 'student', Finding::PROVEN],
            'hidden grade for the teacher' => ['hiddengrade', 'student', 'teacher', null],
            'hidden activity' => ['hidden', '', 'student', Finding::PROVEN],
            'secret for a manager' => ['secret', '', 'manager', Finding::PROVEN],
            'secret for the administrator' => ['secret', '', 'admin', null],
            'public text of a course' => ['course', 'student', 'visitor', Finding::SUSPECTED],
            'text of the site' => ['site', 'student', 'visitor', null],
        ];
    }

    #[DataProvider('views')]
    public function testAudience(string $kind, string $owner, string $role, ?string $level): void
    {
        self::assertSame($level, Audience::judge($kind, $owner, $role)[1] ?? null);
    }

    /**
     * @return array{Site, \ArrayObject<int, list<string>>}
     */
    private function site(): array
    {
        /** @var \ArrayObject<int, list<string>> $calls */
        $calls = new \ArrayObject();
        $docker = new class ($calls) extends Docker {
            /**
             * @param \ArrayObject<int, list<string>> $calls
             */
            public function __construct(private readonly \ArrayObject $calls)
            {
            }

            public function attempt(array $arguments, ?string $input = null, ?string $output = null, int $limit = 600): array
            {
                $this->calls->append($arguments);
                return [0, ''];
            }
        };
        return [new Site($docker, $this->moodle, static function (): void {
        }), $calls];
    }

    public function testTheSiteIsClosedAndRemovesOnlyItself(): void
    {
        [$site, $calls] = $this->site();
        $site->start(PluginFinder::find(self::GATES)[0]);
        $site->remove();
        $names = [];
        foreach ($calls as $call) {
            if ($call[0] === 'network' && $call[1] === 'create') {
                self::assertContains('--internal', $call);
                $names[] = end($call);
            }
            if ($call[0] === 'run') {
                self::assertNotContains('-v', $call, 'A folder of the computer is visible in the container');
                self::assertNotContains('-p', $call);
                self::assertNotContains('--privileged', $call);
                self::assertSame($names[0], $call[(int) array_search('--network', $call, true) + 1]);
                $names[] = $call[(int) array_search('--name', $call, true) + 1];
            }
        }
        self::assertCount(3, $names);
        $removed = [];
        foreach ($calls as $call) {
            if ($call[0] === 'rm' || ($call[0] === 'network' && $call[1] === 'rm')) {
                $removed[] = end($call);
            }
        }
        sort($names);
        sort($removed);
        self::assertSame($names, $removed);
    }

    public function testLeaksBecomeFindings(): void
    {
        $test = new LeakTest(new Analysis(PluginFinder::find(self::GATES)[0]), $this->site()[0]);
        $request = ['entry' => 'open.php', 'path' => '/local/gates/open.php', 'refused' => false, 'live' => [],
            'reason' => ''];
        $marker = ['place' => 'local_gates_entry.body', 'kind' => 'personal', 'owner' => 'student'];
        $world = ['markers' => ['ppm0001q' => $marker], 'notes' => ['A note']];
        $test->judge($world, [
            ['role' => 'visitor', 'markers' => ['ppm0001q'], 'live' => ['ppm0001q']] + $request,
            ['role' => 'peer', 'markers' => ['ppm0001q']] + $request,
            ['role' => 'teacher', 'markers' => ['ppm0001q']] + $request,
            ['entry' => 'row.php', 'role' => 'admin', 'markers' => [], 'refused' => true, 'reason' => 'HTTP 404'] + $request,
        ]);
        self::assertSame(['leak', 'live-markup'], array_column($test->findings, 'rule'));
        self::assertSame('open.php', $test->findings[0]->file);
        self::assertCount(1, $test->findings[0]->steps);
        self::assertSame(['row.php refused every request, so nothing is known about it (HTTP 404)', 'A note'], $test->gaps);
    }

    public function testThePlanNamesParametersWithTypes(): void
    {
        $test = new LeakTest(new Analysis(PluginFinder::find(self::GATES)[0]), $this->site()[0]);
        $pages = array_column($test->plan()['pages'], null, 'name');
        self::assertSame('/local/gates/file.php', $pages['file.php']['path']);
        self::assertSame(['type' => 'PARAM_RAW', 'required' => true], $pages['file.php']['parameters']['name']);
    }

    public function testEachGuardCanBeTakenAway(): void
    {
        $plugin = PluginFinder::find(self::GATES)[0];
        $test = new GuardTest(new Analysis($plugin), $this->site()[0], static function (): void {
        });
        $guards = $test->guards();
        $texts = array_column($guards, 'text');
        self::assertContains('require_login();', $texts);
        self::assertContains('!confirm_sesskey()', $texts);
        $parser = (new \PhpParser\ParserFactory())->createForHostVersion();
        foreach ($guards as $guard) {
            $code = $plugin->read($guard['file']);
            $changed = substr($code, 0, $guard['start']) . $guard['replacement'] . substr($code, $guard['end']);
            self::assertNotNull($parser->parse($changed));
            self::assertSame(substr_count($code, "\n"), substr_count($changed, "\n"));
        }
    }
}
