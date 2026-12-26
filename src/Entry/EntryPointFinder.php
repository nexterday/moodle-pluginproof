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

namespace PluginProof\Entry;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PluginProof\Code\CallResolver;
use PluginProof\Code\CodeBase;
use PluginProof\Code\Literal;
use PluginProof\Code\Unit;

/**
 * Collects all entry points of a plugin.
 */
final class EntryPointFinder
{
    /** Files that Moodle includes itself. */
    private const INCLUDED = ['version.php', 'lib.php', 'locallib.php', 'settings.php', 'styles.php', 'config.php',
        'renderer.php', 'questiontype.php', 'question.php', 'mod_form.php', 'upgradelib.php', 'deprecatedlib.php'];

    /** @var string[] Declared code that does not exist. */
    private array $unresolved = [];

    public function __construct(private readonly CodeBase $code, private readonly CallResolver $calls)
    {
    }

    /**
     * @return EntryPoint[]
     */
    public function all(): array
    {
        $this->unresolved = [];
        return [
            ...$this->scripts(),
            ...$this->webServices(),
            ...$this->callbacks(),
            ...$this->classes(),
            ...$this->mobile(),
            ...$this->background(),
        ];
    }

    /**
     * @return string[]
     */
    public function unresolved(): array
    {
        return $this->unresolved;
    }

    /**
     * @return EntryPoint[]
     */
    private function scripts(): array
    {
        $result = [];
        foreach ($this->code->files as $path => $file) {
            $unit = $this->code->units['file:' . $path];
            if (preg_match('~^(classes|db|lang|tests|backup)/~', $path) || in_array($path, self::INCLUDED, true)) {
                continue;
            }
            if (!$this->includesConfig($unit)) {
                continue;
            }
            $constants = $this->definedConstants($unit);
            $kind = match (true) {
                isset($constants['CLI_SCRIPT']) => Kind::Cli,
                isset($constants['AJAX_SCRIPT']) => Kind::Ajax,
                default => Kind::Page,
            };
            $result[] = new EntryPoint($kind, $path, [$unit], $constants);
        }
        return $result;
    }

    private function includesConfig(Unit $unit): bool
    {
        $includes = (new NodeFinder())->findInstanceOf($unit->statements, Node\Expr\Include_::class);
        foreach ($includes as $include) {
            $strings = (new NodeFinder())->findInstanceOf([$include], Node\Scalar\String_::class);
            foreach ($strings as $string) {
                if (preg_match('~(^|/)config\.php$~', $string->value)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @return array<string, mixed>
     */
    private function definedConstants(Unit $unit): array
    {
        $result = [];
        foreach ($this->calls->calls($unit) as $call) {
            if ($call->isFunction('define')) {
                $name = Literal::value($call->argument(0));
                $value = Literal::value($call->argument(1));
                if (is_string($name) && $value) {
                    $result[$name] = $value;
                }
            }
        }
        return $result;
    }

    /**
     * @return EntryPoint[]
     */
    private function webServices(): array
    {
        $result = [];
        $file = $this->code->files['db/services.php'] ?? null;
        foreach ($file === null ? [] : Literal::assigned($file->statements, 'functions') as $name => $definition) {
            if (!is_array($definition)) {
                continue;
            }
            $class = is_string($definition['classname'] ?? null) ? $definition['classname'] : '';
            $method = is_string($definition['methodname'] ?? null) ? $definition['methodname'] : 'execute';
            $unit = $this->code->method($class, $method);
            if ($unit === null) {
                $this->unresolved[] = "web service $name: $class::$method()";
                continue;
            }
            $result[] = new EntryPoint(Kind::WebService, (string) $name, [$unit], $definition);
        }
        return $result;
    }

    /**
     * Functions in lib.php that Moodle calls for requests.
     *
     * @return EntryPoint[]
     */
    private function callbacks(): array
    {
        $result = [];
        foreach ($this->code->functions as $name => $unit) {
            foreach ($this->code->plugin->functionPrefixes() as $prefix) {
                $kind = match (true) {
                    $name === $prefix . '_pluginfile' => Kind::Files,
                    $name === $prefix . '_inplace_editable' => Kind::Inplace,
                    str_starts_with($name, $prefix . '_output_fragment_') => Kind::Fragment,
                    default => null,
                };
                if ($kind !== null) {
                    $result[$name] = new EntryPoint($kind, $unit->label(), [$unit]);
                }
            }
        }
        return array_values($result);
    }

    /**
     * Classes that Moodle starts because of what they extend.
     *
     * @return EntryPoint[]
     */
    private function classes(): array
    {
        $result = [];
        foreach ($this->code->classes as $class) {
            if (!$class->node instanceof Node\Stmt\Class_ || $class->node->isAbstract()) {
                continue;
            }
            [$kind, $methods] = match (true) {
                $this->code->isA($class->name, 'dynamic_form') => [Kind::DynamicForm, [
                    'check_access_for_dynamic_submission',
                    'set_data_for_dynamic_submission',
                    'process_dynamic_submission',
                ]],
                in_array('core_table\dynamic', $this->code->ancestors($class->name), true) => [Kind::DynamicTable,
                    ['has_capability', 'get_context', 'query_db']],
                $this->code->isA($class->name, 'report_base', 'quiz_default_report', 'attempts_report') => [Kind::Report,
                    ['display']],
                $this->code->isA($class->name, 'adhoc_task') => [Kind::Adhoc, ['execute']],
                default => [null, []],
            };
            if ($kind === null) {
                continue;
            }
            $units = array_filter(array_map(fn(string $m): ?Unit => $this->code->method($class->name, $m), $methods));
            if ($units !== []) {
                $result[] = new EntryPoint($kind, $class->name, array_values($units));
            }
        }
        return $result;
    }

    /**
     * @return EntryPoint[]
     */
    private function mobile(): array
    {
        $result = [];
        $file = $this->code->files['db/mobile.php'] ?? null;
        $addons = $file === null ? [] : Literal::assigned($file->statements, 'addons');
        $class = $this->code->plugin->component . '\output\mobile';
        array_walk_recursive($addons, function (mixed $value, string|int $key) use (&$result, $class): void {
            if ($key !== 'method' || !is_string($value) || isset($result[$value])) {
                return;
            }
            $unit = $this->code->method($class, $value);
            if ($unit === null) {
                $this->unresolved[] = "mobile view $value()";
                return;
            }
            $result[$value] = new EntryPoint(Kind::Mobile, $value, [$unit]);
        });
        return array_values($result);
    }

    /**
     * @return EntryPoint[]
     */
    private function background(): array
    {
        $result = [];
        $events = [];
        $sources = [
            ['db/tasks.php', 'tasks', 'classname', Kind::Task],
            ['db/events.php', 'observers', 'callback', Kind::Observer],
            ['db/hooks.php', 'callbacks', 'callback', Kind::Hook],
        ];
        foreach ($sources as [$path, $variable, $key, $kind]) {
            $file = $this->code->files[$path] ?? null;
            foreach ($file === null ? [] : Literal::assigned($file->statements, $variable) as $definition) {
                $target = is_array($definition) ? ($definition[$key] ?? null) : null;
                $name = is_array($target) ? implode('::', array_filter($target, 'is_string')) : (string) $target;
                $unit = $kind === Kind::Task ? $this->code->method($name, 'execute') : $this->callable($name);
                if ($unit === null) {
                    $this->unresolved[] = $kind->value . ' ' . $name;
                    continue;
                }
                $event = is_array($definition) ? ($definition['eventname'] ?? $definition['hook'] ?? '') : '';
                $id = $kind->value . $unit->id;
                $events[$id][] = is_string($event) ? ltrim($event, '\\') : '';
                $label = trim($name, '\\') . match (count(array_filter($events[$id]))) {
                    0 => '',
                    1 => ' on ' . $events[$id][0],
                    default => ' on ' . count($events[$id]) . ' events',
                };
                $result[$id] = new EntryPoint($kind, $label, [$unit], ['events' => $events[$id]]);
            }
        }
        return array_values($result);
    }

    private function callable(string $name): ?Unit
    {
        if (str_contains($name, '::')) {
            [$class, $method] = explode('::', $name, 2);
            return $this->code->method($class, $method);
        }
        return $this->code->functions[strtolower(ltrim($name, '\\'))] ?? null;
    }
}
