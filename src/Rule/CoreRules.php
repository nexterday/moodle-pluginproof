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
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Code\SourceFile;
use PluginProof\Core\Knowledge;
use PluginProof\Core\Renderers;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Flow\Step;

/**
 * Compares a plugin with the Moodle versions it supports.
 */
final class CoreRules
{
    private const OVERRIDE = '~^templates/((?:core|mod|block|tool|report|format|qtype|gradereport)(?:_\w+)?)/(.+)'
        . '\.mustache$~';

    /** Calls that a method of Moodle needs at least, and how much a copy has in common with it. */
    private const LEAST_CALLS = 5;
    private const LIKENESS = 0.6;

    /** @var Knowledge[] Versions that the plugin supports. */
    private array $versions = [];

    /** @var string[] */
    public array $gaps = [];

    /** @var array<string, array{int, int}[]> Lines by file. */
    private array $oldCode = [];

    public function __construct(private readonly Analysis $analysis, private readonly Collector $findings)
    {
        [$from, $to] = $this->range();
        $all = Knowledge::all();
        foreach ($all as $version) {
            if ($version->branch >= $from && $version->branch <= $to) {
                $this->versions[] = $version;
            }
        }
        $newest = $all === [] ? 0 : $all[count($all) - 1]->branch;
        if ($to !== PHP_INT_MAX && $to > $newest) {
            $this->gaps[] = "Moodle branch $to is not known to this version of PluginProof yet";
        }
        if ($this->versions === []) {
            $this->gaps[] = 'No data for the Moodle versions of this plugin, so deprecated functions were not checked';
        }
    }

    /**
     * @return array{int, int} First and last branch, such as 405 and 503.
     */
    private function range(): array
    {
        $code = $this->analysis->plugin->read('version.php');
        if (preg_match('/\$plugin->supported\s*=\s*(?:\[|array\()\s*(\d+)\s*,\s*(\d+)/', $code, $match)) {
            return [(int) $match[1], (int) $match[2]];
        }
        return [0, PHP_INT_MAX];
    }

    public function run(): void
    {
        if ($this->versions === []) {
            return;
        }
        $this->functions();
        $this->classes();
        $this->capabilities();
        $this->templates();
        $this->renderers();
    }

    private function functions(): void
    {
        $places = [];
        foreach ($this->analysis->code->units as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                $isCore = $call->node instanceof Node\Expr\FuncCall && $call->target === null && $call->name !== '';
                if ($isCore && !$this->isForOldVersion($unit->file, $call->line())) {
                    $places[$call->name][] = [$unit->file->path, $call->line()];
                }
            }
        }
        $this->report('function', $places, static fn(Knowledge $version): array => $version->functions);
    }

    private function classes(): void
    {
        $places = [];
        $finder = new NodeFinder();
        foreach ($this->analysis->code->files as $file) {
            // The type of a parameter may name a class that does not exist as well. Only a call needs it.
            $types = [];
            foreach ($finder->findInstanceOf($file->statements, Node\FunctionLike::class) as $function) {
                foreach ($function->getParams() as $param) {
                    $named = $param->type === null ? [] : [$param->type];
                    foreach ($finder->findInstanceOf($named, Node\Name::class) as $type) {
                        $types[spl_object_id($type)] = true;
                    }
                }
            }
            foreach ($finder->find($file->statements, static fn(Node $n): bool => true) as $node) {
                // To catch, to compare with or to name a class that does not exist is no error.
                $named = match (true) {
                    $node instanceof Node\Expr\FuncCall => [$node->name],
                    $node instanceof Node\Expr\Instanceof_ => [$node->class],
                    $node instanceof Node\Stmt\Catch_ => $node->types,
                    $node instanceof Node\Expr\ClassConstFetch => $node->name instanceof Node\Identifier
                        && $node->name->toLowerString() === 'class' ? [$node->class] : [],
                    default => [],
                };
                foreach ($named as $type) {
                    $types[spl_object_id($type)] = true;
                }
            }
            foreach ($finder->findInstanceOf($file->statements, Node\Name\FullyQualified::class) as $name) {
                $class = $name->toLowerString();
                if (
                    $this->analysis->code->classInfo($class) === null && !isset($types[spl_object_id($name)])
                    && !$this->isForOldVersion($file, $name->getStartLine())
                ) {
                    $places[$class][] = [$file->path, $name->getStartLine()];
                }
            }
        }
        $this->report('class', $places, static fn(Knowledge $version): array => $version->classes);
    }

    /**
     * Code that asks for the version of Moodle or for a function first, and files that are named after old versions.
     */
    private function isForOldVersion(SourceFile $file, int $line): bool
    {
        if (preg_match('~(legacy|compat|_old|pre_?\d)[^/]*(/|\.php$)~i', $file->path)) {
            return true;
        }
        if (!isset($this->oldCode[$file->path])) {
            $this->oldCode[$file->path] = [];
            $finder = new NodeFinder();
            // Also defined('quiz_attempt::FINISHED').
            $asks = static fn(Node $n): bool => ($n instanceof Node\Scalar\String_
                    && preg_match('/^\\\\?[\w\\\\]+::\w+$/', $n->value))
                || ($n instanceof Node\Name || $n instanceof Node\Identifier
                || $n instanceof Node\Expr\Variable) && preg_match(
                    '/(function|class|method|interface)_exists|version|branch/i',
                    $n instanceof Node\Expr\Variable ? (is_string($n->name) ? $n->name : '') : $n->toString()
                ) === 1;
            $functions = array_reverse($finder->findInstanceOf($file->statements, Node\FunctionLike::class));
            $answers = [];
            foreach ($finder->findInstanceOf($file->statements, Node\Expr\Assign::class) as $assign) {
                if (
                    $assign->var instanceof Node\Expr\Variable && is_string($assign->var->name)
                    && $assign->expr instanceof Node\Expr\FuncCall && $finder->findFirst($assign->expr, $asks) !== null
                ) {
                    $answers[$assign->var->name] = true;
                }
            }
            $uses = static fn(Node $n): bool => $asks($n)
                || $n instanceof Node\Expr\Variable && is_string($n->name) && isset($answers[$n->name]);
            foreach (
                $finder->find($file->statements, static fn(Node $n): bool => $n instanceof Node\Stmt\If_
                || $n instanceof Node\Expr\Ternary) as $node
            ) {
                $cond = $node instanceof Node\Stmt\If_ || $node instanceof Node\Expr\Ternary ? $node->cond : null;
                if ($cond !== null && $finder->findFirst($cond, $uses) !== null) {
                    $last = $node instanceof Node\Stmt\If_ ? end($node->stmts) : null;
                    $end = $node->getEndLine();
                    // "if (class_exists(...)) { return ...; }": the rest of the function is for old versions.
                    foreach ($last instanceof Node\Stmt\Return_ ? $functions : [] as $function) {
                        if ($function->getStartLine() <= $node->getStartLine() && $function->getEndLine() >= $end) {
                            $end = $function->getEndLine();
                            break;
                        }
                    }
                    $this->oldCode[$file->path][] = [$node->getStartLine(), $end];
                }
            }
        }
        foreach ($this->oldCode[$file->path] as [$start, $end]) {
            if ($line >= $start && $line <= $end) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string, array{string, int}[]> $places Places of use by name.
     * @param callable(Knowledge): array<string, true> $known
     */
    private function report(string $kind, array $places, callable $known): void
    {
        $last = $this->versions[count($this->versions) - 1];
        foreach ($places as $name => $uses) {
            $name = (string) $name;
            $first = null;
            $missing = null;
            foreach ($this->versions as $version) {
                if (isset($known($version)[$name])) {
                    $first ??= $version;
                } elseif ($first !== null) {
                    $missing ??= $version;
                }
            }
            $isMissingNow = !isset($known($last)[$name]);
            // What a plugin does with the chat runs only on sites that still have the chat.
            $module = $kind === 'function' && $first !== null ? strstr($name, '_', true) . '_add_instance' : '';
            if ($missing !== null && isset($first->functions[$module]) && !isset($missing->functions[$module])) {
                continue;
            }
            if ($missing !== null && $isMissingNow && !$this->isGuarded($name)) {
                $this->add($kind, $name, $uses, $missing->version, $this->newestNote("$kind $name"));
                continue;
            }
            $renamed = $kind === 'class' ? ($last->renamed[$name] ?? null) : null;
            $note = $last->deprecated["$kind $name"] ?? null;
            $note ??= $renamed === null ? null : ['since' => '', 'replacement' => $renamed];
            if ($note !== null) {
                $this->add($kind, $name, $uses, null, $note);
            }
        }
    }

    /**
     * The newest one, because Moodle also corrects its notes.
     *
     * @return array{since: string, replacement: string}|null
     */
    private function newestNote(string $what): ?array
    {
        foreach (array_reverse($this->versions) as $version) {
            if (isset($version->deprecated[$what])) {
                return $version->deprecated[$what];
            }
        }
        return null;
    }

    private function isGuarded(string $name): bool
    {
        // Also a class that the plugin brings itself under the old name, with class_alias().
        $quoted = preg_quote($name, '/');
        $pattern = '/(function|class)_exists\(\s*[\'"\\\\]*' . $quoted . '\b'
            . '|class_alias\([^,;]+,\s*[\'"\\\\]*' . $quoted . '\b/i';
        foreach ($this->analysis->code->files as $file) {
            if (preg_match($pattern, $this->analysis->plugin->read($file->path))) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array{string, int}[] $uses
     * @param array{since: string, replacement: string}|null $note
     */
    private function add(string $kind, string $name, array $uses, ?string $missing, ?array $note): void
    {
        $since = ($note['since'] ?? '') === '' ? '' : " since Moodle {$note['since']}";
        $use = ($note['replacement'] ?? '') === '' ? 'See the upgrade notes of Moodle for the replacement.'
            : "Use {$note['replacement']}.";
        $this->findings->add(new Finding(
            $missing === null ? 'deprecated-core' : 'removed-core',
            $missing === null ? Finding::NOTE : Finding::MEDIUM,
            Finding::TRACED,
            $uses[0][0],
            $uses[0][1],
            $missing === null
                ? "The $kind $name is deprecated$since"
                : "The $kind $name does not exist in Moodle $missing any more, so this code stops with an error there",
            $name,
            array_map(static fn(array $use): Step => new Step('Also used', $use[0], $use[1]), array_slice($uses, 1, 4)),
            $use
        ));
    }

    /**
     * Capabilities of core that do not exist in a supported version.
     */
    private function capabilities(): void
    {
        $own = $this->analysis->plugin->type() . '/' . $this->analysis->plugin->name() . ':';
        foreach ($this->analysis->code->units as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                if (!$call->isFunction('require_capability', 'has_capability')) {
                    continue;
                }
                $name = $this->analysis->code->constant($call->argument(0), $unit->class);
                if (!is_string($name) || !str_starts_with($name, 'moodle/') || str_starts_with($name, $own)) {
                    continue;
                }
                foreach ($this->versions as $version) {
                    if (!isset($version->capabilities[$name])) {
                        $this->findings->add(new Finding(
                            'unknown-capability',
                            Finding::MEDIUM,
                            Finding::TRACED,
                            $unit->file->path,
                            $call->line(),
                            "Moodle $version->version has no capability $name, so the check fails for everybody but "
                                . 'administrators',
                            $name,
                            [],
                            'Correct the name, or ask get_capability_info() first.'
                        ));
                        break;
                    }
                }
            }
        }
    }

    /**
     * Copies of core templates in themes that print a value raw which core escapes.
     */
    private function templates(): void
    {
        $last = $this->versions[count($this->versions) - 1];
        foreach ($this->analysis->plugin->files('mustache') as $path) {
            if (!preg_match(self::OVERRIDE, $path, $match)) {
                continue;
            }
            $core = $last->templates["$match[1]/$match[2]"] ?? [];
            foreach (explode("\n", $this->analysis->plugin->read($path)) as $number => $line) {
                preg_match_all('/\{\{\{\s*([\w.]+)\s*\}\}\}/', $line, $raw);
                foreach ($raw[1] as $name) {
                    if (($core[$name] ?? '') === 'escaped') {
                        $this->findings->add(new Finding(
                            'outdated-template',
                            // The values come from Moodle itself, and most of them are harmless.
                            Finding::LOW,
                            Finding::TRACED,
                            $path,
                            $number + 1,
                            "This copy prints {{{{$name}}}} without escaping, while the template $match[1]/$match[2] of "
                                . "Moodle $last->version escapes it",
                            $name,
                            [],
                            'Take over the current template of Moodle.'
                        ));
                    }
                }
            }
        }
    }

    /**
     * Copies of methods of a renderer without a check that the method of Moodle has.
     */
    private function renderers(): void
    {
        $last = $this->versions[count($this->versions) - 1];
        foreach ($this->analysis->code->units as $unit) {
            $parent = $unit->class?->parent;
            if ($parent === null || !$unit->node instanceof Node\Stmt\ClassMethod) {
                continue;
            }
            $name = $unit->node->name->toString();
            $core = $this->coreMethod($last, strtolower(ltrim($parent, '\\')), strtolower($name));
            $own = Renderers::calls($unit->statements);
            // What calls the original only adds something to it.
            if ($core === null || in_array(strtolower($name), $own, true)) {
                continue;
            }
            // Short methods look alike by chance.
            if (count($core[1]) < self::LEAST_CALLS || Renderers::likeness($core[1], $own) < self::LIKENESS) {
                continue;
            }
            foreach (Renderers::CHECKS as $what => $calls) {
                if (array_intersect($core[1], $calls) === [] || array_intersect($own, $calls) !== []) {
                    continue;
                }
                $this->findings->add(new Finding(
                    'outdated-renderer',
                    Finding::LOW,
                    Finding::SUSPECTED,
                    $unit->file->path,
                    $unit->line(),
                    "The method $name() is much like the one of $core[0] in Moodle $last->version, but "
                        . "$what is missing here",
                    "$name $what",
                    [],
                    'Compare it with the method of Moodle, or call the parent method.'
                ));
            }
        }
    }

    /**
     * @return array{string, string[]}|null Class that has the method, and what it calls.
     */
    private function coreMethod(Knowledge $version, string $class, string $method): ?array
    {
        for ($depth = 0; $depth < 8 && $class !== ''; $depth++) {
            // Old names such as core_renderer.
            $class = isset($version->renderers[$class]) ? $class
                : strtolower($version->renamed[$class] ?? "core\\output\\$class");
            $renderer = $version->renderers[$class] ?? null;
            if (isset($renderer['methods'][$method])) {
                return [$class, $renderer['methods'][$method]];
            }
            $class = $renderer['parent'] ?? '';
        }
        return null;
    }
}
