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

namespace PluginProof\Proof;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Finding\Finding;

/**
 * Takes away one check at a time and runs the tests of the plugin. When they still pass, no test looks after this check.
 */
final class GuardTest
{
    private const CALLS = ['require_capability', 'require_sesskey', 'require_login', 'require_course_login', 'require_admin',
        'validate_context'];
    private const QUESTIONS = ['has_capability', 'has_any_capability', 'confirm_sesskey', 'is_enrolled', 'groups_is_member',
        'groups_user_groups_visible', 'groups_group_visible'];

    /** @var Finding[] */
    public array $findings = [];

    /** @var string[] */
    public array $gaps = [];

    public int $tried = 0;

    /**
     * @param callable(string): void $say
     */
    public function __construct(
        private readonly Analysis $analysis,
        private readonly Site $site,
        private readonly mixed $say
    ) {
    }

    /**
     * All checks with the text that takes them away.
     *
     * @return list<array{file: string, line: int, start: int, end: int, replacement: string, text: string}>
     */
    public function guards(): array
    {
        $result = [];
        foreach ($this->analysis->code->files as $path => $file) {
            if (preg_match('~^(tests|db|lang|backup|cli)/~', (string) $path)) {
                continue;
            }
            $isStatement = static fn(Node $n): bool => $n instanceof Stmt\Expression || $n instanceof Stmt\If_;
            $nodes = (new NodeFinder())->find($file->statements, $isStatement);
            foreach ($nodes as $node) {
                $isCall = $node instanceof Stmt\Expression && in_array($this->nameOf($node->expr), self::CALLS, true);
                $isQuestion = $node instanceof Stmt\If_ && $this->refuses($node->cond);
                if (!$isCall && !$isQuestion) {
                    continue;
                }
                $part = $node instanceof Stmt\If_ ? $node->cond : $node;
                $code = $this->analysis->plugin->read((string) $path);
                $start = $part->getStartFilePos();
                $end = $part->getEndFilePos() + 1;
                $text = trim((string) preg_replace('/\s+/', ' ', substr($code, $start, $end - $start)));
                $result[] = [
                    'file' => (string) $path,
                    'line' => $part->getStartLine(),
                    'start' => $start,
                    'end' => $end,
                    // The number of lines stays the same.
                    'replacement' => ($isCall ? ';' : 'false')
                        . str_repeat("\n", $part->getEndLine() - $part->getStartLine()),
                    'text' => mb_strlen($text) > 110 ? mb_substr($text, 0, 107) . '...' : $text,
                ];
            }
        }
        return $result;
    }

    private function nameOf(Expr $expr): string
    {
        $name = $expr instanceof Expr\FuncCall || $expr instanceof Expr\StaticCall || $expr instanceof Expr\MethodCall
            ? $expr->name : null;
        return $name instanceof Node\Name ? $name->getLast() : ($name instanceof Node\Identifier ? $name->toString() : '');
    }

    /**
     * "if (!has_capability(...))" and "if ($row->userid != $USER->id)".
     */
    private function refuses(Expr $cond): bool
    {
        if ($cond instanceof Expr\BinaryOp\NotEqual || $cond instanceof Expr\BinaryOp\NotIdentical) {
            $isUser = static fn(Node $n): bool => $n instanceof Expr\PropertyFetch && $n->var instanceof Expr\Variable
                && $n->var->name === 'USER' && $n->name instanceof Node\Identifier && $n->name->toString() === 'id';
            return (new NodeFinder())->findFirst([$cond], $isUser) !== null;
        }
        if ($cond instanceof Expr\BinaryOp\BooleanAnd) {
            return $this->refuses($cond->left) && $this->refuses($cond->right);
        }
        return $cond instanceof Expr\BooleanNot && in_array($this->nameOf($cond->expr), self::QUESTIONS, true);
    }

    public function run(int $limit): void
    {
        $guards = $this->guards();
        if ($guards === []) {
            $this->gaps[] = 'No checks found';
            return;
        }
        $plugin = $this->analysis->plugin;
        ($this->say)('Preparing PHPUnit');
        // The libraries are there already, but the script insists on a file of this name.
        $this->site->putText("<?php\nexit(0);\n", '/var/www/html/composer.phar');
        // Moodle 5.1 asks whether public/ can be written, although the file goes to the directory above.
        $this->site->exec(['chown', 'www-data', '/var/www/html', $this->site->root()], 'root');
        $init = $this->site->root() . '/admin/tool/phpunit/cli/init.php';
        $this->site->exec(['php', $init, '--disable-composer'], limit: 1800);
        $command = ['php', '-d', 'memory_limit=2G', '/var/www/html/vendor/bin/phpunit', '-c', '/var/www/html/phpunit.xml',
            '--testsuite', "{$plugin->component}_testsuite", '--stop-on-failure', '--stop-on-error'];
        $start = microtime(true);
        [$code, $text] = $this->site->attempt($command, 1800);
        $time = microtime(true) - $start;
        if ($code !== 0 || !preg_match('/OK/', $text)) {
            throw new \RuntimeException('The tests of the plugin do not pass on the test site, so nothing can be said about '
                . 'its checks: ' . trim(substr($text, -600)));
        }
        $count = count($guards);
        ($this->say)(sprintf('The tests take %d s, %d checks found', ceil($time), $count));
        if ($count > $limit) {
            $this->gaps[] = ($count - $limit) . " of $count checks were not tried, use --limit for more";
            // Spread over the whole plugin instead of the first files only.
            $step = $count / $limit;
            $guards = array_map(static fn(int $n): array => $guards[(int) ($n * $step)], range(0, $limit - 1));
        }
        foreach ($guards as $guard) {
            $this->tryWithout($guard, $command, (int) ceil($time * 3) + 60);
        }
    }

    /**
     * @param array{file: string, line: int, start: int, end: int, replacement: string, text: string} $guard
     * @param list<string> $command
     */
    private function tryWithout(array $guard, array $command, int $limit): void
    {
        $code = $this->analysis->plugin->read($guard['file']);
        $target = $this->site->directory($this->analysis->plugin) . '/' . $guard['file'];
        $changed = substr($code, 0, $guard['start']) . $guard['replacement'] . substr($code, $guard['end']);
        $this->site->putText($changed, $target);
        $this->tried++;
        try {
            [$exit] = $this->site->attempt($command, $limit);
        } catch (\RuntimeException) {
            // Endless without the check: the tests have noticed.
            $exit = 1;
        } finally {
            $this->site->putText($code, $target);
        }
        if ($exit === 0) {
            $this->findings[] = new Finding(
                'untested-guard',
                Finding::LOW,
                Finding::PROVEN,
                $guard['file'],
                $guard['line'],
                "All tests still pass without this check: $guard[text]",
                $guard['text'],
                [],
                'Add a test with a person who must be refused.'
            );
        }
    }
}
