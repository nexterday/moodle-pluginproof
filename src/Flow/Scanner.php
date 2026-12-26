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

namespace PluginProof\Flow;

use PluginProof\Analysis;
use PluginProof\Code\Unit;
use PluginProof\Entry\EntryPoint;
use PluginProof\Entry\KeyedPlaces;
use PluginProof\Entry\Kind;
use PluginProof\Finding\Collector;
use PluginProof\Js\Scripts;
use PluginProof\Template\Runner;

/**
 * Starts the code of a plugin at each entry point and follows the values.
 */
final class Scanner
{
    /** The first pass learns what is stored, the second one uses it, the third one reports. */
    private const PASSES = 3;

    public readonly Interpreter $interpreter;
    public readonly Outputs $outputs;
    public readonly Runner $templates;
    private readonly Storage $storage;
    private readonly Scripts $scripts;

    /** @var string[] Files that could not be read and are not covered by the result. */
    public array $errors = [];

    /** @var array<string, Value> What each web service returns. */
    public array $services = [];

    public function __construct(private readonly Analysis $analysis, Collector $findings)
    {
        $this->outputs = new Outputs($findings, new KeyedPlaces($analysis->code));
        $this->storage = new Storage();
        $world = new World(new Schema($analysis->plugin), $this->storage, $analysis->plugin);
        $this->interpreter = new Interpreter($analysis->code, $analysis->calls, $world, $this->outputs);
        $this->templates = new Runner($analysis->plugin, $this->outputs);
        $this->interpreter->useTemplates($this->templates);
        $this->scripts = new Scripts($analysis->plugin, $this->outputs, $this->templates);
    }

    public function run(): void
    {
        for ($pass = 1; $pass <= self::PASSES; $pass++) {
            $this->outputs->findings->active($pass === self::PASSES);
            $this->interpreter->nextPass();
            $this->storage->nextPass();
            $this->outputs->nextPass();
            $this->templates->nextPass();
            foreach ($this->analysis->entries as $entry) {
                $this->start($entry);
            }
            $this->scripts->learned($this->services, $this->interpreter->scripts);
            $this->scripts->run();
            foreach ($this->analysis->code->units as $unit) {
                if ($this->isWorthwhile($unit)) {
                    $this->startAlone($unit);
                }
            }
        }
        $this->templates->parseAll();
        $this->errors = [...$this->templates->errors, ...$this->scripts->errors];
        foreach (array_keys($this->interpreter->unfinished) as $unit) {
            $this->errors[] = "$unit is too large and was followed in part only";
        }
        if ($this->interpreter->exhausted()) {
            $this->errors[] = 'The plugin is too large, some functions were not followed';
        }
    }

    /**
     * Installation, upgrades and restore run without foreign input that this tool could follow.
     */
    private function isWorthwhile(Unit $unit): bool
    {
        return !isset($this->interpreter->visited[$unit->id]) || $unit->class !== null
            ? !preg_match('~^(backup|db|cli)/~', $unit->file->path) && !str_contains($unit->file->path, '/privacy/')
            : false;
    }

    private function startAlone(Unit $unit): void
    {
        $object = $unit->class !== null ? $this->interpreter->unknownObject($unit->class->key()) : null;
        $this->interpreter->run($unit, [], $object);
    }

    private function start(EntryPoint $entry): void
    {
        $html = !in_array($entry->kind, [Kind::Ajax, Kind::Cli, Kind::Task, Kind::Adhoc], true);
        foreach ($entry->units as $unit) {
            $object = $unit->class !== null && $unit->node instanceof \PhpParser\Node\Stmt\ClassMethod
                && !$unit->node->isStatic() ? $this->interpreter->unknownObject($unit->class->key()) : null;
            $result = $this->interpreter->run($unit, $this->arguments($entry, $unit), $object, 0, $html);
            if ($entry->kind === Kind::WebService) {
                $this->services[$entry->name] = $this->declared($unit, $result);
            }
        }
    }

    /**
     * Moodle refuses results that do not match the declared types.
     */
    private function declared(Unit $unit, Value $result): Value
    {
        $class = $unit->class;
        $name = substr($unit->id, (int) strrpos($unit->id, ':') + 1);
        $returns = $class === null ? null : $this->analysis->code->method($class->name, 'execute_returns')
            ?? $this->analysis->code->method($class->name, $name . '_returns');
        return $returns === null ? $result : self::limited($result, $this->interpreter->run($returns, []));
    }

    /**
     * Moodle checks the parameters of a service by their declared types before it calls the function.
     */
    private function parameterTypes(Unit $unit): ?Value
    {
        $class = $unit->class;
        $name = substr($unit->id, (int) strrpos($unit->id, ':') + 1);
        $declared = $class === null ? null : $this->analysis->code->method($class->name, $name . '_parameters');
        $types = $declared === null ? null : $this->interpreter->run($declared, []);
        return $types?->class === 'external_structure' ? $types : null;
    }

    private static function limited(Value $value, Value $type): Value
    {
        if ($type->class === 'external_value') {
            $name = (string) ($type->fields['type'] ?? Value::safe())->constant();
            if (in_array($name, ['PARAM_TEXT', 'PARAM_NOTAGS'], true)) {
                return $value->text(static fn(string $s): string => $s === Value::RAW ? Value::PLAIN : $s);
            }
            return in_array($name, ['', 'PARAM_RAW', 'PARAM_RAW_TRIMMED', 'PARAM_CLEANHTML'], true) ? $value : Value::safe();
        }
        if ($type->class === 'external_list' && $type->items !== null) {
            $result = new Value();
            $result->items = self::limited(Value::join($value->items, ...array_values($value->fields)), $type->items);
            return $result;
        }
        if ($type->class === 'external_structure') {
            $result = Value::object();
            foreach ($type->fields as $name => $field) {
                $result->fields[$name] = self::limited($value->fields[$name] ?? Value::unknown(), $field);
            }
            return $result;
        }
        return $value;
    }

    /**
     * What a request can put into the arguments of an entry point.
     *
     * @return array<string, Value>
     */
    private function arguments(EntryPoint $entry, Unit $unit): array
    {
        $names = match ($entry->kind) {
            Kind::Files => ['filearea', 'args'],
            Kind::Fragment, Kind::Mobile => ['args'],
            Kind::Inplace => ['itemtype', 'newvalue'],
            default => [],
        };
        $result = [];
        $types = $entry->kind === Kind::WebService ? array_values($this->parameterTypes($unit)->fields ?? []) : [];
        foreach ($unit->params() as $position => $param) {
            $name = $param->var instanceof \PhpParser\Node\Expr\Variable && is_string($param->var->name)
                ? $param->var->name : '';
            $byService = $entry->kind === Kind::WebService;
            $byPosition = $entry->kind === Kind::Fragment || $entry->kind === Kind::Mobile;
            if ($byService || $byPosition || in_array($name, $names, true)) {
                // A fragment needs the session key, so a link of somebody else cannot fill in its parameters.
                $isCertain = $entry->kind !== Kind::Fragment;
                $line = $param->getStartLine();
                $origin = new Origin(Origin::REQUEST, "The parameter \"$name\"", $unit->file->path, $line, $isCertain);
                $result[$name] = Value::of(Value::RAW, $origin);
            }
            if (isset($types[$position])) {
                $result[$name] = $this->interpreter->validated($types[$position], $unit, $param->getStartLine(), $name);
            }
        }
        return $result;
    }
}
