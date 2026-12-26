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

/**
 * Names that are known in a part of a script, with everything that is ever assigned to them.
 */
final class Scope
{
    /** @var array<string, Binding[]> */
    private array $names = [];

    public function __construct(public readonly ?Scope $parent, public readonly bool $isFunction)
    {
    }

    public function declare(string $name): void
    {
        $this->names[$name] ??= [];
    }

    public function owner(string $name): ?self
    {
        for ($scope = $this; $scope !== null; $scope = $scope->parent) {
            if (isset($scope->names[$name])) {
                return $scope;
            }
        }
        return null;
    }

    public function add(string $name, Binding $binding): void
    {
        $scope = $this->owner($name) ?? $this;
        $scope->names[$name][] = $binding;
    }

    /**
     * @return Binding[]
     */
    public function bindings(string $name): array
    {
        return $this->owner($name)->names[$name] ?? [];
    }

    public function forFunction(): self
    {
        $scope = $this;
        while (!$scope->isFunction && $scope->parent !== null) {
            $scope = $scope->parent;
        }
        return $scope;
    }
}
