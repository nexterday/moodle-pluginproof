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

use Peast\Peast;

/**
 * A script of the plugin with its names, functions and calls.
 */
final class Module
{
    private const BLOCKS = ['BlockStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'CatchClause'];

    public readonly Node $root;

    /** @var array<string, Node> Functions that other scripts and pages can call. */
    public array $exports = [];

    /** @var array<string, Node[]> Values assigned to properties of "this" or of an object, by property. */
    public array $properties = [];

    /** @var array<string, Node[]> Functions by the name of the method or property. */
    public array $methods = [];

    /** @var Node[] */
    public array $calls = [];

    /** @var Node[] */
    public array $writes = [];

    /** @var Node[] */
    public array $all = [];

    /** @var array<int, Node[]> Return values of functions. */
    public array $returns = [];

    /**
     * @param string $name Name for require(), such as local_example/editor.
     */
    public function __construct(public readonly string $name, public readonly string $path, string $code)
    {
        $this->root = Node::from(Peast::latest($code, ['sourceType' => Peast::SOURCE_TYPE_MODULE])->parse());
        $this->scopes($this->root, new Scope(null, true), null);
        foreach ($this->all as $node) {
            $this->bind($node);
        }
    }

    private function scopes(Node $node, Scope $scope, ?Node $function): void
    {
        $this->all[] = $node;
        if ($node->type === 'FunctionDeclaration') {
            $scope->declare((string) $node->get('id')?->text('name'));
        }
        if ($node->isFunction()) {
            $scope = new Scope($scope, true);
            $function = $node;
            if ($node->type === 'ArrowFunctionExpression' && $node->get('body')?->type !== 'BlockStatement') {
                $this->returns[spl_object_id($node)] = array_filter([$node->get('body')]);
            }
        } elseif (in_array($node->type, self::BLOCKS, true)) {
            $scope = new Scope($scope, false);
        }
        $node->scope = $scope;
        if ($node->type === 'VariableDeclaration') {
            $target = $node->text('kind') === 'var' ? $scope->forFunction() : $scope;
            foreach ($node->list('declarations') as $declaration) {
                foreach (self::names($declaration?->get('id')) as $name) {
                    $target->declare($name);
                }
            }
        }
        if ($node->type === 'ReturnStatement' && $function !== null && $node->get('argument') !== null) {
            $this->returns[spl_object_id($function)][] = $node->get('argument');
        }
        foreach ($node->children() as $child) {
            $this->scopes($child, $scope, $function);
        }
    }

    /**
     * @return string[]
     */
    private static function names(?Node $pattern): array
    {
        if ($pattern === null) {
            return [];
        }
        if ($pattern->type === 'Identifier') {
            return [$pattern->text('name')];
        }
        $names = [];
        foreach ([...$pattern->list('properties'), ...$pattern->list('elements')] as $part) {
            $names = [...$names, ...self::names($part?->get('value') ?? $part)];
        }
        return [...$names, ...self::names($pattern->get('left')), ...self::names($pattern->get('argument'))];
    }

    private function bind(Node $node): void
    {
        $scope = $node->scope ?? new Scope(null, true);
        switch ($node->type) {
            case 'VariableDeclarator':
                $loop = $node->parent?->parent;
                if ($loop !== null && in_array($loop->type, ['ForOfStatement', 'ForInStatement'], true)) {
                    if ($loop->type === 'ForOfStatement' && $loop->get('right') !== null) {
                        $this->pattern($node->get('id'), Binding::ELEMENT, $loop->get('right'), [], $scope);
                    }
                } elseif ($node->get('init') !== null) {
                    $this->pattern($node->get('id'), Binding::VALUE, $node->get('init'), [], $scope);
                    $this->method((string) $node->get('id')?->text('name'), $node->get('init'));
                }
                break;
            case 'AssignmentExpression':
                $this->assignment($node, $scope);
                break;
            case 'FunctionDeclaration':
            case 'FunctionExpression':
            case 'ArrowFunctionExpression':
                if ($node->type === 'FunctionDeclaration' && $node->get('id') !== null) {
                    $name = $node->get('id')->text('name');
                    ($scope->parent ?? $scope)->add($name, new Binding(Binding::VALUE, $node));
                    $this->method($name, $node);
                }
                foreach ($node->list('params') as $index => $param) {
                    foreach (self::names($param) as $name) {
                        $scope->declare($name);
                    }
                    $this->pattern($param, Binding::PARAMETER, $node, [], $scope, $index);
                }
                break;
            case 'MethodDefinition':
            case 'Property':
            case 'PropertyDefinition':
                $name = $node->key('key');
                $value = $node->get('value');
                if ($name !== null && $value !== null && $node->parent?->type !== 'ObjectPattern') {
                    $this->method($name, $value);
                    if ($node->type === 'PropertyDefinition') {
                        $this->properties[$name][] = $value;
                    }
                }
                break;
            case 'CallExpression':
            case 'NewExpression':
                $this->calls[] = $node;
                break;
            case 'ImportDeclaration':
                foreach ($node->list('specifiers') as $specifier) {
                    $local = $specifier?->get('local')?->text('name');
                    if ($specifier !== null && $local !== null) {
                        $imported = match ($specifier->type) {
                            'ImportDefaultSpecifier' => 'default',
                            'ImportNamespaceSpecifier' => '*',
                            default => (string) $specifier->get('imported')?->text('name'),
                        };
                        $source = (string) $node->get('source')?->text('value');
                        $scope->declare($local);
                        $scope->add($local, new Binding(Binding::IMPORT, $node, [$source], 0, null, $imported));
                    }
                }
                break;
            case 'ExportNamedDeclaration':
                $this->export($node);
                break;
            case 'ExportDefaultDeclaration':
                foreach ($node->get('declaration')?->list('properties') ?? [] as $property) {
                    $value = $property?->get('value');
                    if ($property !== null && $value !== null) {
                        $this->exports[(string) $property->key('key')] = $value;
                    }
                }
                if ($node->get('declaration') !== null) {
                    $this->exports['default'] = $node->get('declaration');
                }
                break;
        }
    }

    private function export(Node $node): void
    {
        $declaration = $node->get('declaration');
        if ($declaration?->get('id') !== null) {
            $this->exports[$declaration->get('id')->text('name')] = $declaration;
        }
        foreach ($declaration?->list('declarations') ?? [] as $one) {
            if ($one?->get('id') !== null && $one->get('init') !== null) {
                $this->exports[$one->get('id')->text('name')] = $one->get('init');
            }
        }
        foreach ($node->list('specifiers') as $specifier) {
            if ($specifier?->get('local') !== null) {
                $this->exports[(string) $specifier->get('exported')?->text('name')] = $specifier->get('local');
            }
        }
    }

    private function method(string $name, Node $value): void
    {
        if ($name !== '' && $value->isFunction()) {
            $this->methods[$name][] = $value;
        }
    }

    private function assignment(Node $node, Scope $scope): void
    {
        $left = $node->get('left');
        $right = $node->get('right');
        if ($left === null || $right === null) {
            return;
        }
        if ($left->type === 'MemberExpression') {
            $this->writes[] = $node;
            $name = $left->key('property');
            if ($name !== null) {
                $this->properties[$name][] = $right;
                $this->method($name, $right);
            }
            return;
        }
        $this->pattern($left, Binding::VALUE, $right, [], $scope);
    }

    /**
     * @param array<int, string|null> $path
     */
    private function pattern(?Node $target, string $kind, Node $value, array $path, Scope $scope, int $index = 0): void
    {
        $default = null;
        if ($target?->type === 'AssignmentPattern') {
            $default = $target->get('right');
            $target = $target->get('left');
        }
        if ($target?->type === 'Identifier') {
            $scope->add($target->text('name'), new Binding($kind, $value, $path, $index, $default));
        } elseif ($target?->type === 'ObjectPattern') {
            foreach ($target->list('properties') as $property) {
                if ($property?->type === 'AssignmentProperty' || $property?->type === 'Property') {
                    $deeper = [...$path, $property->key('key')];
                    $this->pattern($property->get('value'), $kind, $value, $deeper, $scope, $index);
                }
            }
        } elseif ($target?->type === 'ArrayPattern') {
            foreach ($target->list('elements') as $position => $element) {
                $this->pattern($element, $kind, $value, [...$path, (string) $position], $scope, $index);
            }
        }
    }
}
