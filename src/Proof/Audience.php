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

namespace PluginProof\Proof;

use PluginProof\Finding\Finding;

/**
 * Says who may see a piece of marked data.
 */
final class Audience
{
    /** People of the site and what they are, for the report. */
    public const ROLES = [
        'visitor' => 'Somebody without a login',
        'unenrolled' => 'A user who is in no course',
        'stranger' => 'A student of another course',
        'student' => 'A student',
        'peer' => 'A student of another group',
        'groupteacher' => 'A non-editing teacher of another group',
        'teacher' => 'An editing teacher',
        'manager' => 'A manager',
        'admin' => 'An administrator',
    ];

    /**
     * @param string $kind Kind of the marker, see resources/site/seed.php.
     * @param string $owner Person that the data belongs to: student and peer are in course A, stranger in course B.
     * @return array{string, string}|null Severity and level, or null when nothing is wrong.
     */
    public static function judge(string $kind, string $owner, string $role): ?array
    {
        if ($role === 'admin' || ($role === 'manager' && $kind !== 'secret')) {
            return null;
        }
        $isOutside = in_array($role, ['visitor', 'unenrolled', 'stranger'], true);
        return match ($kind) {
            'secret' => [Finding::HIGH, Finding::PROVEN],
            'hidden' => $isOutside || in_array($role, ['student', 'peer'], true) ? [Finding::MEDIUM, Finding::PROVEN] : null,
            'hiddengrade' => $role === 'teacher' || $role === 'groupteacher' ? null : [Finding::HIGH, Finding::PROVEN],
            'personal' => self::personal($owner, $role, $isOutside),
            // Files and texts of a course can be public on purpose.
            'file', 'course' => $isOutside && $role !== $owner ? [Finding::MEDIUM, Finding::SUSPECTED] : null,
            default => null,
        };
    }

    /**
     * @return array{string, string}|null
     */
    private static function personal(string $owner, string $role, bool $isOutside): ?array
    {
        if ($role === $owner) {
            return null;
        }
        if ($isOutside) {
            return [Finding::HIGH, Finding::PROVEN];
        }
        if ($owner === 'stranger') {
            // The person of another course. A teacher of course A has no business with it.
            return [Finding::HIGH, Finding::PROVEN];
        }
        return match ($role) {
            'teacher' => null,
            'groupteacher' => $owner === 'peer' ? null : [Finding::MEDIUM, Finding::PROVEN],
            // Students often see each other's work on purpose, as in a forum. A person has to judge that.
            default => [Finding::MEDIUM, Finding::SUSPECTED],
        };
    }
}
