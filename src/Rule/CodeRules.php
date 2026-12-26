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

namespace PluginProof\Rule;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Code\Call;
use PluginProof\Code\Unit;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;

/**
 * Functions that are dangerous by themselves, and secrets in the code.
 */
final class CodeRules
{
    private const SHELL = ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'proc_open', 'pcntl_exec'];

    private const SECRETS = [
        'a private key' => '/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'
            . '\s*(?:\\\\[nr]|["\'.\s])*[A-Za-z0-9+\/]{40}/',
        'an access key of AWS' => '/\bAKIA[0-9A-Z]{16}\b/',
        'a token of GitHub' => '/\bgh[pousr]_[A-Za-z0-9]{36,}\b/',
        'a key of Google' => '/\bAIza[0-9A-Za-z_-]{35}\b/',
        'a token of Slack' => '/\bxox[abprs]-[0-9A-Za-z-]{10,}/',
    ];

    private readonly NodeFinder $finder;

    public function __construct(private readonly Analysis $analysis, private readonly Collector $findings)
    {
        $this->finder = new NodeFinder();
    }

    public function run(): void
    {
        foreach ($this->analysis->code->units as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                $this->call($unit, $call);
            }
            foreach ($this->finder->findInstanceOf($unit->statements, Expr\Eval_::class) as $node) {
                $this->add(
                    'dangerous-call',
                    Finding::MEDIUM,
                    Finding::SUSPECTED,
                    $unit,
                    $node->getStartLine(),
                    'eval() runs a text as code',
                    'eval',
                    'Avoid eval().'
                );
            }
        }
        $this->secrets();
    }

    private function add(
        string $rule,
        string $severity,
        string $level,
        Unit $unit,
        int $line,
        string $message,
        string $subject,
        string $advice
    ): void {
        $file = $unit->file->path;
        $this->findings->add(new Finding($rule, $severity, $level, $file, $line, $message, $subject, [], $advice));
    }

    private function call(Unit $unit, Call $call): void
    {
        if ($call->node instanceof Expr\New_) {
            $this->setting($unit, $call);
            return;
        }
        $isEvent = $call->node instanceof Expr\StaticCall && $call->name === 'create';
        if ($isEvent && str_contains((string) $call->class, '\\event\\')) {
            $this->logged($unit, $call);
            return;
        }
        if (!$call->node instanceof Expr\FuncCall || $call->target !== null) {
            return;
        }
        if (in_array($call->name, ['mtrace', 'error_log', 'debugging', 'var_dump', 'print_r', 'mtrace_exception'], true)) {
            $this->logged($unit, $call);
            return;
        }
        if ($call->name === 'unserialize' && !$this->allowsNoClasses($call)) {
            $this->add(
                'unserialize',
                Finding::MEDIUM,
                Finding::SUSPECTED,
                $unit,
                $call->line(),
                'unserialize() can create objects of any class from the text it gets',
                'unserialize',
                "Use json_decode(), unserialize_array(), or the option 'allowed_classes' => false."
            );
        } elseif (in_array($call->name, self::SHELL, true) && !$this->isSafeCommand($unit, $call)) {
            $this->add(
                'shell-command',
                Finding::MEDIUM,
                Finding::SUSPECTED,
                $unit,
                $call->line(),
                "$call->name() gets a command that is put together without escapeshellarg()",
                $call->name,
                'Hand the command over as a list to proc_open(), or escape each part.'
            );
        } elseif ($call->name === 'curl_init' || $call->name === 'curl_multi_init') {
            $this->add(
                'raw-curl',
                Finding::LOW,
                Finding::TRACED,
                $unit,
                $call->line(),
                "$call->name() ignores the proxy, the blocked hosts and the allowed ports of the site",
                $call->name,
                'Use the class curl of Moodle or \core\http_client.'
            );
        }
    }

    /**
     * "mtrace(get_config('local_x', 'apikey'))".
     */
    private function logged(Unit $unit, Call $call): void
    {
        $finder = new NodeFinder();
        // "get_config(...) ? 'set' : 'missing'" looks at the secret and does not write it.
        $looks = [];
        $isQuestion = static fn(Node $n): bool => $n instanceof Expr\Ternary && $n->if !== null
            || $n instanceof Expr\BooleanNot || $n instanceof Expr\Empty_;
        foreach ($finder->find($call->node->getArgs(), $isQuestion) as $question) {
            $part = $question instanceof Expr\Ternary ? $question->cond : $question;
            foreach ($finder->findInstanceOf([$part], Expr\FuncCall::class) as $inner) {
                $looks[spl_object_id($inner)] = true;
            }
        }
        foreach ($finder->findInstanceOf($call->node->getArgs(), Expr\FuncCall::class) as $inner) {
            if (isset($looks[spl_object_id($inner)])) {
                continue;
            }
            $isConfig = $inner->name instanceof Node\Name && $inner->name->toLowerString() === 'get_config'
                && isset($inner->getArgs()[1]);
            $name = $isConfig ? $this->analysis->code->constant($inner->getArgs()[1]->value, $unit->class) : null;
            if (is_string($name) && preg_match('/(secret|password|apikey|api_key|token|privatekey)$/i', $name)) {
                $this->add(
                    'secret-in-log',
                    Finding::MEDIUM,
                    Finding::TRACED,
                    $unit,
                    $call->line(),
                    $call->name === 'create' ? "An event contains the setting $name"
                        : "$call->name() writes the setting $name",
                    $name,
                    'Write whether the setting is filled in, not its value.'
                );
            }
        }
    }

    private function isOwnText(Node $node): bool
    {
        if ($node instanceof Expr\Variable) {
            return $node->name === 'SESSION';
        }
        return $node instanceof Expr\FuncCall && $node->name instanceof Node\Name
            && $node->name->toLowerString() === 'serialize';
    }

    private function allowsNoClasses(Call $call): bool
    {
        $text = $call->argument(0);
        // A copy of an object, or a value that the site itself put into the session.
        $isOwn = $text === null ? null : $this->finder->findFirst($text, $this->isOwnText(...));
        if ($isOwn !== null) {
            return true;
        }
        $options = $call->argument(1);
        foreach ($options instanceof Expr\Array_ ? $options->items : [] as $item) {
            if ($item->key instanceof Node\Scalar\String_ && $item->key->value === 'allowed_classes') {
                return !($item->value instanceof Expr\ConstFetch && $item->value->name->toLowerString() === 'true');
            }
        }
        return false;
    }

    private function isSafeCommand(Unit $unit, Call $call): bool
    {
        $command = $call->argument(0);
        // Scripts for the command line are started by somebody who can run commands anyway.
        if (str_starts_with($unit->file->path, 'cli/')) {
            return true;
        }
        if ($command === null || is_string($this->analysis->code->constant($command, $unit->class))) {
            return true;
        }
        $isList = static fn(?Expr $e): bool => $e instanceof Expr\Array_;
        if ($command instanceof Expr\Variable && is_string($command->name)) {
            foreach ($unit->params() as $param) {
                if ($param->var instanceof Expr\Variable && $param->var->name === $command->name) {
                    return $param->type instanceof Node\Identifier && $param->type->toLowerString() === 'array';
                }
            }
            $name = $command->name;
            $assigned = $this->finder->find($unit->statements, static fn(Node $n): bool => $n instanceof Expr\Assign
                && $n->var instanceof Expr\Variable && $n->var->name === $name);
            foreach ($assigned as $assign) {
                if ($assign instanceof Expr\Assign && $isList($assign->expr)) {
                    return true;
                }
            }
        }
        foreach ($this->analysis->calls->calls($unit) as $other) {
            $made = $other->target === null ? [] : $this->analysis->calls->calls($other->target);
            foreach ([$other, ...$made] as $part) {
                if ($part->isFunction('escapeshellarg')) {
                    return true;
                }
            }
        }
        return $isList($command);
    }

    /**
     * Passwords and tokens in settings that show them as plain text.
     */
    private function setting(Unit $unit, Call $call): void
    {
        $name = $this->analysis->code->constant($call->argument(0), $unit->class);
        $class = (string) $call->class;
        if (
            is_string($name) && str_ends_with($class, 'admin_setting_configtext')
            && preg_match('/(secret|password|passwd|apikey|api_key|privatekey|accesstoken)$/i', $name)
        ) {
            $this->add(
                'visible-secret',
                Finding::LOW,
                Finding::TRACED,
                $unit,
                $call->line(),
                "The setting $name shows a secret as plain text, also in the log of settings",
                $name,
                'Use admin_setting_configpasswordunmask or admin_setting_encryptedpassword.'
            );
        }
    }

    private function secrets(): void
    {
        foreach (['php', 'js', 'json', 'xml', 'yml', 'txt', 'pem', 'key', 'env'] as $extension) {
            foreach ($this->analysis->plugin->files($extension) as $path) {
                $content = $this->analysis->plugin->read($path);
                foreach (self::SECRETS as $what => $pattern) {
                    if (preg_match($pattern, $content, $match, PREG_OFFSET_CAPTURE)) {
                        $line = substr_count($content, "\n", 0, $match[0][1]) + 1;
                        // The secret itself does not belong into a report.
                        $this->findings->add(new Finding(
                            'secret-in-code',
                            Finding::HIGH,
                            Finding::SUSPECTED,
                            $path,
                            $line,
                            "The file seems to contain $what",
                            $what,
                            [],
                            'Remove it, and make a new one, because the old one stays in the history.'
                        ));
                    }
                }
            }
        }
    }
}
