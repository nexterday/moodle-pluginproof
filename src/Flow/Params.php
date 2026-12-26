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

/**
 * What the types PARAM_* leave of a text.
 */
final class Params
{
    private const PLAIN = ['PARAM_TEXT', 'PARAM_NOTAGS'];
    private const RAW = ['PARAM_RAW', 'PARAM_RAW_TRIMMED', 'PARAM_AUTH_RAW', 'PARAM_PASSWORD'];

    public static function clean(string|int|null $type, Origin $origin): Value
    {
        return match (true) {
            $type === null => Value::unknown(),
            in_array($type, self::PLAIN, true) => Value::of(Value::PLAIN, $origin),
            in_array($type, self::RAW, true) => Value::of(Value::RAW, $origin),
            // Both go through clean_text(), which removes scripts but leaves quotation marks.
            $type === 'PARAM_CLEANHTML', $type === 'PARAM_CLEAN' => Value::of(Value::HTML, $origin),
            is_string($type) && str_starts_with($type, 'PARAM_') => Value::safe(),
            default => Value::unknown(),
        };
    }
}
