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

namespace PluginProof\Finding;

use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

/**
 * The file .pluginproof.yml: findings that somebody has looked at and accepted.
 */
final class Settings
{
    public const FILE = '.pluginproof.yml';

    /** @var string[] Problems that a person should know, such as entries that have ended. */
    public array $notes = [];

    /**
     * @param array<int, array{rule: string, file: string, reason: string, until: string}> $suppressions
     */
    private function __construct(private readonly array $suppressions, private readonly string $today)
    {
        foreach ($suppressions as $entry) {
            if ($entry['until'] !== '' && $entry['until'] < $this->today) {
                $this->notes[] = "The suppression of $entry[rule] in $entry[file] ended on $entry[until]";
            }
        }
    }

    public static function none(): self
    {
        return new self([], '');
    }

    public static function load(string $path, ?string $today = null): self
    {
        try {
            $content = Yaml::parse((string) file_get_contents($path));
        } catch (ParseException $error) {
            throw new \InvalidArgumentException("$path cannot be read: {$error->getMessage()}");
        }
        $content ??= [];
        if (!is_array($content) || array_diff(array_keys($content), ['suppress']) !== []) {
            throw new \InvalidArgumentException("$path may only contain the list \"suppress\"");
        }
        $list = [];
        foreach (is_array($content['suppress'] ?? null) ? $content['suppress'] : [] as $number => $entry) {
            $entry = is_array($entry) ? $entry : [];
            $position = 'Entry ' . ((int) $number + 1) . " in $path";
            foreach (['rule', 'file', 'reason'] as $name) {
                if (!is_string($entry[$name] ?? null) || trim($entry[$name]) === '') {
                    throw new \InvalidArgumentException("$position has no $name");
                }
            }
            $until = $entry['until'] ?? '';
            // Symfony turns a date without quotation marks into a time stamp.
            $until = is_int($until) ? gmdate('Y-m-d', $until) : (string) $until;
            if ($until !== '' && !preg_match('/^\d{4}-\d\d-\d\d$/', $until)) {
                throw new \InvalidArgumentException("$position needs a date such as 2027-06-30 in \"until\"");
            }
            $unknown = array_diff(array_keys($entry), ['rule', 'file', 'reason', 'until']);
            if ($unknown !== []) {
                throw new \InvalidArgumentException("$position has the unknown field " . reset($unknown));
            }
            $list[] = ['rule' => $entry['rule'], 'file' => $entry['file'], 'reason' => $entry['reason'], 'until' => $until];
        }
        return new self($list, $today ?? gmdate('Y-m-d'));
    }

    /**
     * The reason why a finding is not reported, or null.
     */
    public function reason(Finding $finding): ?string
    {
        foreach ($this->suppressions as $entry) {
            $isOver = $entry['until'] !== '' && $entry['until'] < $this->today;
            if (!$isOver && $entry['rule'] === $finding->rule && fnmatch($entry['file'], $finding->file)) {
                return $entry['reason'];
            }
        }
        return null;
    }
}
