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

/**
 * The access checks of one entry point, as shown in the table.
 */
final class AccessRow
{
    public const PRESENT = 'present';
    public const PARTLY = 'conditional';
    public const CORE = 'by Moodle';
    public const MISSING = 'missing';
    public const NOT_NEEDED = 'not needed';

    /**
     * @param Guard[] $guards
     */
    public function __construct(public readonly EntryPoint $entry, public readonly array $guards)
    {
    }

    /**
     * @return Guard[]
     */
    public function of(string $type): array
    {
        return array_values(array_filter($this->guards, static fn(Guard $guard): bool => $guard->type === $type));
    }

    public function login(): string
    {
        $kind = $this->entry->kind;
        if (!$kind->isRequest()) {
            return self::NOT_NEEDED;
        }
        if ($kind->loginByCore()) {
            return self::CORE;
        }
        if ($kind === Kind::WebService && ($this->entry->declaration['loginrequired'] ?? true) !== false) {
            return self::CORE;
        }
        foreach ($this->guards as $guard) {
            $admin = $guard->type === Guard::CAPABILITY && $guard->enforced
                && ($guard->detail === 'moodle/site:config' || str_starts_with($guard->detail, 'admin page'));
            if ($admin || ($guard->type === Guard::LOGIN && $guard->enforced)) {
                return self::PRESENT;
            }
        }
        return $this->of(Guard::LOGIN) === [] ? self::MISSING : self::PARTLY;
    }

    public function capability(): string
    {
        if (!$this->entry->kind->isRequest()) {
            return self::NOT_NEEDED;
        }
        $guards = $this->of(Guard::CAPABILITY);
        foreach ($guards as $guard) {
            if ($guard->enforced) {
                return self::PRESENT;
            }
        }
        return $guards === [] ? self::MISSING : self::PARTLY;
    }

    public function sesskey(): string
    {
        $kind = $this->entry->kind;
        if (!$kind->isRequest() || $this->of(Guard::WRITE) === []) {
            return self::NOT_NEEDED;
        }
        if ($kind->sesskeyByCore()) {
            return self::CORE;
        }
        return $this->of(Guard::SESSKEY) === [] ? self::MISSING : self::PRESENT;
    }

    public function groups(): string
    {
        return $this->of(Guard::GROUPS) === [] ? 'none seen' : self::PRESENT;
    }

    /**
     * @return string[]
     */
    public function capabilities(): array
    {
        return array_values(array_unique(array_map(
            static fn(Guard $guard): string => $guard->detail,
            $this->of(Guard::CAPABILITY)
        )));
    }

    /**
     * @return string[]
     */
    public function writes(): array
    {
        return array_values(array_unique(array_map(
            static fn(Guard $guard): string => $guard->detail,
            $this->of(Guard::WRITE)
        )));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'kind' => $this->entry->kind->value,
            'name' => $this->entry->name,
            'file' => $this->entry->file(),
            'line' => $this->entry->line(),
            'login' => $this->login(),
            'capability' => $this->capability(),
            'capabilities' => $this->capabilities(),
            'sesskey' => $this->sesskey(),
            'groups' => $this->groups(),
            'writes' => $this->writes(),
            'evidence' => array_map(static fn(Guard $guard): array => [
                'type' => $guard->type,
                'detail' => $guard->detail,
                'enforced' => $guard->enforced,
                'place' => $guard->place(),
                'path' => $guard->path,
            ], $this->guards),
        ];
    }
}
