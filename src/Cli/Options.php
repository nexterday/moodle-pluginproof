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

namespace PluginProof\Cli;

/**
 * Command, paths and options of a call.
 */
final class Options
{
    /**
     * @param string[] $paths
     * @param array<string, string> $values
     */
    private function __construct(
        public readonly string $command,
        public readonly array $paths,
        private readonly array $values,
    ) {
    }

    /**
     * @param string[] $arguments
     */
    public static function parse(array $arguments): self
    {
        $plain = [];
        $values = [];
        foreach ($arguments as $argument) {
            if (preg_match('/^--([a-z][a-z-]*)(?:=(.*))?$/s', $argument, $match)) {
                $values[$match[1]] = $match[2] ?? '1';
            } elseif (str_starts_with($argument, '-') && $argument !== '-') {
                throw new \InvalidArgumentException("Unknown option: $argument");
            } else {
                $plain[] = $argument;
            }
        }
        $command = array_shift($plain) ?? 'help';
        if (isset($values['version'])) {
            $command = 'version';
        } elseif (isset($values['help'])) {
            $command = 'help';
        }
        return new self($command, $plain, $values);
    }

    public function path(int $number = 0): string
    {
        return $this->paths[$number] ?? throw new \InvalidArgumentException("The command \"$this->command\" needs a path.");
    }

    public function get(string $name, string $default = ''): string
    {
        return $this->values[$name] ?? $default;
    }

    public function has(string $name): bool
    {
        return isset($this->values[$name]);
    }

    /**
     * Refuses options that the command does not know, so that a typing error is not ignored.
     */
    public function allow(string ...$names): void
    {
        foreach (array_keys($this->values) as $name) {
            if (!in_array($name, $names, true)) {
                throw new \InvalidArgumentException("The command \"$this->command\" has no option --$name.");
            }
        }
    }

    /**
     * @param non-empty-list<string> $allowed The first one is used when the option is not given.
     */
    public function oneOf(string $name, array $allowed): string
    {
        $value = $this->get($name, $allowed[0]);
        if (!in_array($value, $allowed, true) || ($this->has($name) && $value === '')) {
            $names = implode(', ', array_unique(array_filter($allowed)));
            throw new \InvalidArgumentException("--$name must be one of: $names");
        }
        return $value;
    }
}
