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

namespace PluginProof\Js;

use PluginProof\Flow\HtmlBuilder;
use PluginProof\Flow\Functions;
use PluginProof\Flow\Origin;
use PluginProof\Flow\Outputs;
use PluginProof\Flow\Value;
use PluginProof\Plugin\Plugin;
use PluginProof\Template\Runner;

/**
 * Follows values through the scripts of a plugin, backwards from the places that write HTML.
 */
final class Scripts
{
    private const MAX_DEPTH = 24;
    private const MAX_WORK = 40000;

    /** Methods that hand over the entries of a list. */
    private const EACH = ['map', 'forEach', 'filter', 'find', 'some', 'every', 'flatMap', 'each', 'findLast'];

    /** Methods that keep the text as it is. */
    private const SAME = ['trim', 'toString', 'toUpperCase', 'toLowerCase', 'slice', 'substring', 'substr', 'normalize',
        'filter', 'reverse', 'sort', 'concat', 'padStart', 'padEnd', 'catch', 'finally', 'at', 'flat', 'values', 'find',
        'pop', 'shift'];

    private const HARMLESS = ['encodeURIComponent', 'encodeURI', 'parseInt', 'parseFloat', 'Number', 'Boolean', 'isNaN'];

    /** @var array<string, Module> */
    private array $modules = [];

    /** @var string[] Scripts that could not be read. */
    public array $errors = [];

    /** @var array<int, true> */
    private array $active = [];

    /** @var array<int, array<int, Value>> Arguments of the functions that are being followed. */
    private array $bound = [];

    /** @var array<int, Value> */
    private array $cache = [];

    private int $work = 0;
    private Module $module;

    /** @var array<int, Module> Which module a function belongs to. */
    private array $owner = [];

    /** @var array<int, array{Module, Node}[]> Calls by the function that they reach. */
    private array $callers = [];

    /**
     * @param array<string, Value> $services What web services return.
     * @param array<string, Value> $started Arguments from js_call_amd().
     */
    public function __construct(
        private readonly Plugin $plugin,
        private readonly Outputs $outputs,
        private readonly Runner $templates,
        private array $services = [],
        private array $started = [],
    ) {
        foreach ($plugin->files('js') as $path) {
            if (!str_starts_with($path, 'amd/src/')) {
                continue;
            }
            $name = $plugin->component . '/' . substr($path, 8, -3);
            try {
                $this->modules[$name] = new Module($name, $path, $plugin->read($path));
            } catch (\Peast\Syntax\Exception $error) {
                $this->errors[] = "$path: {$error->getMessage()}";
            }
        }
        foreach ($this->modules as $module) {
            foreach ($module->all as $node) {
                if ($node->isFunction()) {
                    $this->owner[spl_object_id($node)] = $module;
                }
            }
        }
        foreach ($this->modules as $module) {
            foreach ($module->calls as $call) {
                foreach ($this->targets($call->get('callee'), $module) as $target) {
                    $this->callers[spl_object_id($target)][] = [$module, $call];
                }
            }
        }
    }

    /**
     * @param array<string, Value> $services
     * @param array<string, Value> $started
     */
    public function learned(array $services, array $started): void
    {
        $this->services = $services;
        $this->started = $started;
        $this->cache = [];
    }

    public function run(): void
    {
        foreach ($this->modules as $module) {
            $this->module = $module;
            foreach ($module->writes as $write) {
                $this->work = 0;
                $this->write($write);
            }
            foreach ($module->calls as $call) {
                $this->work = 0;
                $this->sink($call);
            }
        }
    }

    private function html(Value $value, string $how, int $line): void
    {
        $this->outputs->html($value, $how, $this->module->path, $line);
    }

    private function write(Node $write): void
    {
        $left = $write->get('left');
        $right = $write->get('right');
        $name = $left?->key('property');
        if ($left === null || $right === null || $name === null) {
            return;
        }
        if (in_array($name, ['innerHTML', 'outerHTML', 'srcdoc'], true)) {
            $this->html($this->value($right), $name, $write->line);
        } elseif ($left->get('object')?->key('property') === 'dataset') {
            $this->outputs->rememberAttribute(self::dataName($name), $this->value($right));
        }
    }

    private static function dataName(string $name): string
    {
        return 'data-' . strtolower((string) preg_replace('/([A-Z])/', '-$1', $name));
    }

    /**
     * Reports text that a call adds to the page as HTML.
     */
    private function sink(Node $call): void
    {
        $callee = $call->get('callee');
        $arguments = $call->list('arguments');
        $line = $call->line;
        if ($callee?->type === 'Identifier') {
            $name = $callee->text('name');
            if (in_array($name, ['$', 'jQuery'], true) && ($arguments[0] ?? null) !== null) {
                $value = $this->value($arguments[0]);
                if ($arguments[0]->type !== 'Identifier' && $this->isMarkup($arguments[0])) {
                    $this->html($value, 'jQuery', $line);
                }
            } elseif ($this->importedFrom($callee) === 'core/toast') {
                $this->argument($arguments[0] ?? null, 'the toast', $line);
            }
            return;
        }
        $name = $callee?->key('property');
        $object = $callee?->get('object');
        if ($callee === null || $name === null || $object === null) {
            return;
        }
        $source = $this->importedFrom($object);
        switch ($name) {
            case 'insertAdjacentHTML':
                $this->argument($arguments[1] ?? null, $name, $line);
                break;
            case 'createContextualFragment':
                $this->argument($arguments[0] ?? null, $name, $line);
                break;
            case 'setAttribute':
                $attribute = $arguments[0] ?? null;
                if (
                    $attribute?->type === 'Literal' && str_starts_with($attribute->text('value'), 'data-')
                    && ($arguments[1] ?? null) !== null
                ) {
                    $this->outputs->rememberAttribute($attribute->text('value'), $this->value($arguments[1]));
                }
                break;
            case 'html':
            case 'append':
            case 'prepend':
            case 'before':
            case 'after':
            case 'replaceWith':
                if ($this->isJquery($object)) {
                    foreach ($arguments as $argument) {
                        if ($argument !== null && !$this->isJquery($argument)) {
                            $this->argument($argument, "$name()", $line);
                        }
                    }
                }
                break;
            case 'write':
                if ($object->text('name') === 'document') {
                    $this->argument($arguments[0] ?? null, 'document.write()', $line);
                }
                break;
            case 'setTitle':
            case 'setBody':
            case 'setFooter':
                $this->argument($arguments[0] ?? null, "$name() of the dialogue", $line);
                break;
            case 'add':
                if ($source === 'core/toast') {
                    $this->argument($arguments[0] ?? null, 'the toast', $line);
                }
                break;
            case 'create':
                if ($source !== null && str_contains(strtolower($source), 'modal') && ($arguments[0] ?? null) !== null) {
                    $this->options($arguments[0], ['title', 'body', 'footer'], 'the dialogue', $line);
                }
                break;
            case 'addNotification':
                if (($arguments[0] ?? null) !== null) {
                    $this->options($arguments[0], ['message', 'title'], 'the notification', $line);
                }
                break;
            case 'alert':
            case 'confirm':
            case 'saveCancel':
            case 'saveCancelPromise':
            case 'deleteCancel':
            case 'deleteCancelPromise':
                if ($source === 'core/notification') {
                    foreach (array_slice($arguments, 0, 2) as $argument) {
                        $this->argument($argument, "Notification.$name()", $line);
                    }
                }
                break;
            case 'render':
            case 'renderForPromise':
                if ($source === 'core/templates' && ($arguments[0] ?? null) !== null) {
                    $context = ($arguments[1] ?? null) !== null ? $this->value($arguments[1]) : Value::safe();
                    foreach ($this->value($arguments[0])->constants as $template) {
                        $this->templates->run((string) $template, $context);
                    }
                }
                break;
        }
    }

    private function argument(?Node $argument, string $how, int $line): void
    {
        if ($argument !== null) {
            $this->html($this->value($argument), $how, $line);
        }
    }

    /**
     * @param string[] $names
     */
    private function options(Node $object, array $names, string $how, int $line): void
    {
        $value = $this->value($object);
        foreach ($names as $name) {
            if (isset($value->fields[$name])) {
                $this->html($value->fields[$name], $how, $line);
            }
        }
    }

    private function isMarkup(Node $node): bool
    {
        if ($node->type === 'Literal' || $node->type === 'TemplateElement') {
            return str_contains($node->text('value'), '<');
        }
        foreach ($node->type === 'CallExpression' ? [] : $node->children() as $child) {
            if ($this->isMarkup($child)) {
                return true;
            }
        }
        return false;
    }

    private function isJquery(Node $node, int $depth = 0): bool
    {
        if ($node->type === 'Identifier') {
            if (str_starts_with($node->text('name'), '$')) {
                return true;
            }
            foreach ($depth < 4 ? $node->scope?->bindings($node->text('name')) ?? [] : [] as $binding) {
                $isValue = $binding->kind === Binding::VALUE && $binding->path === [];
                if ($isValue && $this->isJquery($binding->node, $depth + 1)) {
                    return true;
                }
            }
            return false;
        }
        if ($node->type === 'CallExpression') {
            $callee = $node->get('callee');
            if ($callee?->type === 'Identifier') {
                return in_array($callee->text('name'), ['$', 'jQuery'], true);
            }
            $inner = $callee?->get('object');
            return $inner !== null && in_array($callee->key('property'), ['find', 'closest', 'parent', 'children', 'first',
                'last', 'eq', 'addClass', 'removeClass', 'attr', 'next', 'prev', 'empty', 'on', 'css', 'append',
                'html'], true)
                && $this->isJquery($inner, $depth + 1);
        }
        return false;
    }

    private function importedFrom(Node $node): ?string
    {
        if ($node->type !== 'Identifier') {
            return null;
        }
        foreach ($node->scope?->bindings($node->text('name')) ?? [] as $binding) {
            if ($binding->kind === Binding::IMPORT) {
                return (string) $binding->path[0];
            }
            if ($binding->kind === Binding::PARAMETER) {
                $source = $this->definedAs($binding);
                if ($source !== null) {
                    return $source;
                }
            }
        }
        return null;
    }

    /**
     * The older way: define(['core/toast'], function(Toast) {...}).
     */
    private function definedAs(Binding $binding): ?string
    {
        $call = $binding->node->parent;
        $function = $call?->type === 'CallExpression' ? $call->get('callee')?->text('name') : null;
        if ($call === null || !in_array($function, ['define', 'require'], true)) {
            return null;
        }
        foreach ($call->list('arguments') as $argument) {
            if ($argument?->type === 'ArrayExpression') {
                return ($argument->list('elements')[$binding->index] ?? null)?->text('value');
            }
        }
        return null;
    }

    /**
     * Functions of the plugin that an expression may stand for.
     *
     * @return Node[]
     */
    private function targets(?Node $callee, Module $module, int $depth = 0): array
    {
        if ($callee === null || $depth > 6) {
            return [];
        }
        if ($callee->isFunction()) {
            return [$callee];
        }
        if ($callee->type === 'Identifier') {
            $result = [];
            foreach ($callee->scope?->bindings($callee->text('name')) ?? [] as $binding) {
                if ($binding->kind === Binding::VALUE && $binding->path === []) {
                    $result = [...$result, ...$this->targets($binding->node, $module, $depth + 1)];
                } elseif ($binding->kind === Binding::IMPORT) {
                    $result = [...$result, ...$this->exported((string) $binding->path[0], $binding->name, $module, $depth)];
                }
            }
            return $result;
        }
        if ($callee->type === 'MemberExpression') {
            $name = $callee->key('property');
            $object = $callee->get('object');
            if ($name === null || $object === null) {
                return [];
            }
            if ($object->type === 'ThisExpression') {
                return $module->methods[$name] ?? [];
            }
            if ($object->type === 'Identifier') {
                foreach ($object->scope?->bindings($object->text('name')) ?? [] as $binding) {
                    if ($binding->kind === Binding::IMPORT) {
                        return $this->exported((string) $binding->path[0], $name, $module, $depth);
                    }
                    if ($binding->kind === Binding::VALUE && $binding->node->type === 'ObjectExpression') {
                        return $module->methods[$name] ?? [];
                    }
                }
            }
        }
        return [];
    }

    /**
     * @return Node[]
     */
    private function exported(string $source, string $name, Module $from, int $depth): array
    {
        if (str_starts_with($source, './')) {
            $source = substr($from->name, 0, (int) strrpos($from->name, '/')) . substr($source, 1);
        }
        $module = $this->modules[$source] ?? null;
        $node = $module->exports[$name] ?? null;
        return $module === null || $node === null ? [] : $this->targets($node, $module, $depth + 1);
    }

    private function value(Node $node, int $depth = 0): Value
    {
        $id = spl_object_id($node);
        if (isset($this->active[$id]) || $depth > self::MAX_DEPTH || $this->work++ > self::MAX_WORK) {
            return new Value();
        }
        if ($this->bound === [] && isset($this->cache[$id])) {
            return $this->cache[$id];
        }
        $this->active[$id] = true;
        $result = $this->evaluate($node, $depth + 1);
        unset($this->active[$id]);
        if ($this->bound === [] && $this->active === []) {
            $this->cache[$id] = $result;
        }
        return $result;
    }

    private function evaluate(Node $node, int $depth): Value
    {
        switch ($node->type) {
            case 'Literal':
                return Value::safe($node->text('value'));
            case 'TemplateLiteral':
                $parts = [];
                foreach ($node->list('quasis') as $index => $quasi) {
                    $parts[] = (string) $quasi?->text('value');
                    $expression = $node->list('expressions')[$index] ?? null;
                    if ($expression !== null) {
                        $parts[] = $this->value($expression, $depth);
                    }
                }
                return HtmlBuilder::join($parts, $this->module->path, $node->line);
            case 'BinaryExpression':
                if ($node->text('operator') !== '+') {
                    return Value::safe();
                }
                $parts = [];
                $this->sum($node, $parts, $depth);
                return HtmlBuilder::join($parts, $this->module->path, $node->line);
            case 'LogicalExpression':
                $right = $this->child($node, 'right', $depth);
                return $node->text('operator') === '&&' ? $right : Value::join($this->child($node, 'left', $depth), $right);
            case 'ConditionalExpression':
                return Value::join($this->child($node, 'consequent', $depth), $this->child($node, 'alternate', $depth));
            case 'AssignmentExpression':
                return $this->child($node, 'right', $depth);
            case 'AwaitExpression':
            case 'SpreadElement':
                return $this->child($node, 'argument', $depth);
            case 'ParenthesizedExpression':
            case 'ChainExpression':
                return $this->child($node, 'expression', $depth);
            case 'SequenceExpression':
                $list = $node->list('expressions');
                $last = end($list);
                return $last instanceof Node ? $this->value($last, $depth) : Value::safe();
            case 'UnaryExpression':
            case 'UpdateExpression':
                return Value::safe();
            case 'ArrayExpression':
                $list = new Value();
                foreach ($node->list('elements') as $index => $element) {
                    if ($element !== null) {
                        $list->fields[$index] = $this->value($element, $depth);
                    }
                }
                return $list;
            case 'ObjectExpression':
                return $this->object($node, $depth);
            case 'Identifier':
                return $this->identifier($node, $depth);
            case 'MemberExpression':
                return $this->member($node, $depth);
            case 'CallExpression':
                return $this->call($node, $depth);
        }
        return Value::unknown();
    }

    private function child(Node $node, string $name, int $depth): Value
    {
        $child = $node->get($name);
        return $child === null ? Value::safe() : $this->value($child, $depth);
    }

    /**
     * @param array<int, string|Value> $parts
     */
    private function sum(Node $node, array &$parts, int $depth): void
    {
        if ($node->type === 'ParenthesizedExpression' && $node->get('expression') !== null) {
            $node = $node->get('expression');
        }
        if ($node->type === 'BinaryExpression' && $node->text('operator') === '+') {
            foreach (['left', 'right'] as $side) {
                if ($node->get($side) !== null) {
                    $this->sum($node->get($side), $parts, $depth);
                }
            }
            return;
        }
        $parts[] = $node->type === 'Literal' ? $node->text('value') : $this->value($node, $depth);
    }

    private function object(Node $node, int $depth): Value
    {
        $object = Value::object();
        foreach ($node->list('properties') as $property) {
            if ($property?->type === 'SpreadElement') {
                $spread = $this->child($property, 'argument', $depth);
                $object->fields = array_merge($object->fields, $spread->fields);
                $object->states += $spread->states;
                continue;
            }
            $name = $property?->key('key');
            if ($property === null || $property->get('value') === null) {
                continue;
            }
            $value = $this->value($property->get('value'), $depth);
            if ($name === null) {
                $object->items = Value::join($object->items, $value);
            } else {
                $object->fields[$name] = $value;
            }
        }
        return $object;
    }

    private function identifier(Node $node, int $depth): Value
    {
        $bindings = $node->scope?->bindings($node->text('name')) ?? [];
        if ($bindings === []) {
            return $node->text('name') === 'undefined' ? Value::safe() : Value::unknown();
        }
        $values = [];
        foreach ($bindings as $binding) {
            $value = match ($binding->kind) {
                Binding::VALUE => $this->value($binding->node, $depth),
                Binding::ELEMENT => $this->entries($this->value($binding->node, $depth)),
                Binding::PARAMETER => $this->parameter($binding, $depth),
                default => Value::unknown(),
            };
            foreach ($binding->path as $key) {
                $value = $this->field($value, $key);
            }
            $values[] = $value;
            if ($binding->default !== null) {
                $values[] = $this->value($binding->default, $depth);
            }
        }
        return Value::join(...$values);
    }

    private function entries(Value $list): Value
    {
        if ($list->fields === [] && $list->items === null) {
            return $list->isUnknown() ? Value::unknown() : $list;
        }
        return Value::join($list->items, ...array_values($list->fields));
    }

    /**
     * What a function gets: from the call that is being followed, or from all calls.
     */
    private function parameter(Binding $binding, int $depth): Value
    {
        $function = $binding->node;
        $id = spl_object_id($function);
        if (isset($this->bound[$id])) {
            return $this->bound[$id][$binding->index] ?? Value::safe();
        }
        $values = [];
        $parent = $function->parent;
        if ($parent?->type === 'CallExpression' && in_array($function, $parent->list('arguments'), true)) {
            $values[] = $this->callbackArgument($parent, $binding->index, $depth);
        }
        foreach ($this->callers[$id] ?? [] as [$module, $call]) {
            $argument = $call->list('arguments')[$binding->index] ?? null;
            if ($argument !== null) {
                $values[] = $this->inside($module, fn(): Value => $this->value($argument, $depth));
            }
        }
        $module = $this->owner[$id] ?? $this->module;
        foreach ($module->exports as $name => $node) {
            $start = $this->started["$module->name::$name"] ?? null;
            if ($start !== null && in_array($function, $this->targets($node, $module), true)) {
                $values[] = $start->fields[$binding->index] ?? $start->items ?? Value::unknown();
            }
        }
        return $values === [] ? Value::unknown() : Value::join(...$values);
    }

    /**
     * @param callable(): Value $body
     */
    private function inside(Module $module, callable $body): Value
    {
        $before = $this->module;
        $this->module = $module;
        try {
            return $body();
        } finally {
            $this->module = $before;
        }
    }

    private function callbackArgument(Node $call, int $index, int $depth): Value
    {
        $callee = $call->get('callee');
        $name = $callee?->key('property');
        $object = $callee?->get('object');
        if ($name === null || $object === null) {
            return Value::unknown();
        }
        if (in_array($name, ['then', 'done'], true)) {
            $value = $this->value($object, $depth);
            return $index === 0 ? $value : Value::safe();
        }
        if (in_array($name, self::EACH, true)) {
            $list = $this->value($object, $depth);
            return $index === 0 ? $this->entries($list) : Value::safe();
        }
        if ($name === 'reduce') {
            return $index === 1 ? $this->entries($this->value($object, $depth)) : Value::unknown();
        }
        return Value::unknown();
    }

    private function field(Value $value, ?string $name): Value
    {
        if ($name === null) {
            return $this->entries($value);
        }
        if ($name === 'length') {
            return Value::safe();
        }
        if (isset($value->fields[$name])) {
            return $value->fields[$name];
        }
        if ($value->items !== null) {
            return $value->items;
        }
        return $value->class === 'dataset'
            ? $this->outputs->attribute(self::dataName($name)) ?? Value::unknown()
            : Value::unknown();
    }

    private function member(Node $node, int $depth): Value
    {
        $object = $node->get('object');
        $name = $node->key('property');
        if ($object === null) {
            return Value::unknown();
        }
        if ($name === 'dataset') {
            return Value::object('dataset');
        }
        if ($name === 'innerHTML' || $name === 'outerHTML') {
            return Value::safe();
        }
        if (in_array($name, ['search', 'hash'], true) && $object->key('property') === 'location') {
            $origin = new Origin(Origin::REQUEST, 'The address of the page', $this->module->path, $node->line);
            return Value::of(Value::RAW, $origin);
        }
        if ($object->type === 'ThisExpression') {
            $written = $this->module->properties[(string) $name] ?? [];
            $values = array_map(fn(Node $n): Value => $this->value($n, $depth), $written);
            return $values === [] ? Value::unknown() : Value::join(...$values);
        }
        $value = $this->value($object, $depth);
        if ($name === null) {
            $key = $node->get('property') !== null ? $this->value($node->get('property'), $depth)->constant() : null;
            return $this->field($value, $key === null ? null : (string) $key);
        }
        return $this->field($value, $name);
    }

    private function call(Node $node, int $depth): Value
    {
        $callee = $node->get('callee');
        $arguments = $node->list('arguments');
        if ($callee === null) {
            return Value::unknown();
        }
        $targets = $this->targets($callee, $this->module);
        if ($targets !== []) {
            $results = array_map(fn(Node $target): Value => $this->follow($target, $arguments, $depth), $targets);
            return Value::join(...$results);
        }
        $first = fn(): Value => ($arguments[0] ?? null) !== null ? $this->value($arguments[0], $depth) : Value::safe();
        if ($callee->type === 'Identifier') {
            $name = $callee->text('name');
            if (in_array($name, self::HARMLESS, true)) {
                return Value::safe();
            }
            if ($name === 'String') {
                return $first();
            }
            if (in_array($name, ['getString', 'get_string'], true) || $this->importedFrom($callee) === 'core/str') {
                return $this->string($arguments, $depth);
            }
            return Value::unknown();
        }
        $name = $callee->key('property');
        $object = $callee->get('object');
        if ($name === null || $object === null) {
            return Value::unknown();
        }
        $source = $this->importedFrom($object);
        if ($source === 'core/str') {
            return $this->string($arguments, $depth);
        }
        if ($source === 'core/templates') {
            return Value::safe();
        }
        if ($source === 'core/ajax' && $name === 'call') {
            return $this->services($arguments[0] ?? null, $depth);
        }
        $class = $object->text('name');
        if ($class === 'Math' || $class === 'Date') {
            return Value::safe();
        }
        if ($class === 'Object' || $class === 'Array' || ($class === 'Promise' && $name !== 'race')) {
            $list = $first();
            if ($name === 'keys') {
                return Value::unknown();
            }
            return $name === 'entries' ? Functions::listOf(Functions::listOf($this->entries($list))) : $list;
        }
        if ($class === 'JSON') {
            return $name === 'parse' ? ($first()->json ?? Value::unknown()) : Value::unknown();
        }
        switch ($name) {
            case 'getAttribute':
            case 'attr':
            case 'data':
                $attribute = count($arguments) === 1 ? (string) $first()->constant() : '';
                $attribute = $name === 'data' ? 'data-' . $attribute : $attribute;
                return str_starts_with($attribute, 'data-')
                    ? $this->outputs->attribute($attribute) ?? Value::unknown()
                    : Value::unknown();
            case 'replace':
            case 'replaceAll':
                return $this->replaced($this->value($object, $depth), $arguments, $depth);
            case 'join':
                return HtmlBuilder::join([$this->entries($this->value($object, $depth))], $this->module->path, $node->line);
            case 'map':
            case 'flatMap':
            case 'then':
                $callback = $arguments[0] ?? null;
                $functions = $this->targets($callback, $this->module);
                if ($functions === []) {
                    return Value::unknown();
                }
                $input = $this->value($object, $depth);
                $input = $name === 'then' ? $input : $this->entries($input);
                $results = array_map(fn(Node $f): Value => $this->follow($f, [], $depth, [$input]), $functions);
                return $name === 'then' ? Value::join(...$results) : Functions::listOf(Value::join(...$results));
            case 'toFixed':
            case 'indexOf':
            case 'includes':
            case 'getTime':
            case 'toLocaleString':
            case 'toLocaleDateString':
            case 'toLocaleTimeString':
                return Value::safe();
        }
        return in_array($name, self::SAME, true) ? $this->value($object, $depth) : Value::unknown();
    }

    /**
     * @param array<int, Node|null> $arguments
     * @param Value[]|null $values
     */
    private function follow(Node $function, array $arguments, int $depth, ?array $values = null): Value
    {
        $id = spl_object_id($function);
        if (isset($this->bound[$id])) {
            return new Value();
        }
        $values ??= array_map(
            fn(?Node $a): Value => $a === null ? Value::safe() : $this->value($a, $depth),
            $arguments
        );
        $module = $this->owner[$id] ?? $this->module;
        $this->bound[$id] = $values;
        $before = $this->active;
        $this->active = [];
        try {
            return $this->inside($module, function () use ($module, $id, $depth): Value {
                $results = array_map(fn(Node $r): Value => $this->value($r, $depth), $module->returns[$id] ?? []);
                return $results === [] ? Value::safe() : Value::join(...$results);
            });
        } finally {
            unset($this->bound[$id]);
            $this->active = $before;
        }
    }

    /**
     * @param array<int, Node|null> $arguments
     */
    private function string(array $arguments, int $depth): Value
    {
        $parameter = $arguments[2] ?? null;
        return $parameter === null ? Value::safe() : Functions::merge($this->value($parameter, $depth));
    }

    /**
     * Own functions for escaping replace the special characters.
     *
     * @param array<int, Node|null> $arguments
     */
    private function replaced(Value $value, array $arguments, int $depth): Value
    {
        $pattern = $arguments[0] ?? null;
        $search = $pattern?->text('pattern') ?? '';
        $search = $search !== '' ? $search : ($pattern?->text('value') ?? '');
        if (str_contains($search, '<') && !str_contains($search, '[^')) {
            $quotes = str_contains($search, '"');
            return $value->text(static fn(string $s): string => $quotes ? Value::escape($s, Value::FULL)
                : (in_array($s, Value::UNSAFE, true) ? Value::PLAIN : $s));
        }
        if ($search === '"' || $search === "'") {
            return $value->text(static fn(string $s): string => $s === Value::PLAIN ? Value::FULL . $s : $s);
        }
        $new = ($arguments[1] ?? null) !== null && !$arguments[1]->isFunction() ? $this->value($arguments[1], $depth) : null;
        return $new === null ? $value : Functions::merge($value, $new);
    }

    private function services(?Node $list, int $depth): Value
    {
        $result = new Value();
        foreach ($list?->list('elements') ?? [] as $index => $request) {
            $name = null;
            foreach ($request?->list('properties') ?? [] as $property) {
                if ($property?->key('key') === 'methodname' && $property->get('value') !== null) {
                    $name = $this->value($property->get('value'), $depth)->constant();
                }
            }
            $result->fields[$index] = $this->services[(string) $name] ?? Value::unknown();
        }
        return $result->fields === [] ? Value::unknown() : $result;
    }
}
