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

use PluginProof\Flow\Step;

/**
 * A fault with its evidence.
 */
final class Finding
{
    public const HIGH = 'high';
    public const MEDIUM = 'medium';
    public const LOW = 'low';
    public const NOTE = 'note';

    public const PROVEN = 'proven';
    public const TRACED = 'traced';
    public const SUSPECTED = 'suspected';

    public const SEVERITIES = [self::NOTE, self::LOW, self::MEDIUM, self::HIGH];

    /**
     * @param string $rule Name of the rule, such as xss-attribute.
     * @param string $severity high, medium, low or note.
     * @param string $level proven, traced or suspected.
     * @param string $subject What it is about, without line numbers. Part of the fingerprint.
     * @param Step[] $steps The way from the source to the output.
     */
    public function __construct(
        public readonly string $rule,
        public readonly string $severity,
        public readonly string $level,
        public readonly string $file,
        public readonly int $line,
        public readonly string $message,
        public readonly string $subject,
        public readonly array $steps = [],
        public readonly string $advice = '',
    ) {
    }

    public function rank(): int
    {
        return (int) array_search($this->severity, self::SEVERITIES, true);
    }
}
