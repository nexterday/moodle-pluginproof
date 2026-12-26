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

namespace PluginProof\Core;

/**
 * Names of components by the directory they are in.
 */
final class Components
{
    private const TYPES = ['mod' => 'mod', 'blocks' => 'block', 'local' => 'local', 'theme' => 'theme',
        'course/format' => 'format', 'question/type' => 'qtype', 'question/bank' => 'qbank',
        'question/behaviour' => 'qbehaviour', 'admin/tool' => 'tool', 'report' => 'report', 'enrol' => 'enrol',
        'auth' => 'auth', 'grade/report' => 'gradereport', 'grade/import' => 'gradeimport', 'filter' => 'filter',
        'repository' => 'repository', 'mod/assign/submission' => 'assignsubmission',
        'mod/assign/feedback' => 'assignfeedback', 'mod/quiz/report' => 'quiz', 'mod/quiz/accessrule' => 'quizaccess',
        'payment/gateway' => 'paygw', 'lib/editor' => 'editor', 'media/player' => 'media',
        'message/output' => 'message', 'lib/editor/tiny/plugins' => 'tiny'];

    public static function name(string $directory): string
    {
        $parent = dirname($directory);
        if (isset(self::TYPES[$parent])) {
            return self::TYPES[$parent] . '_' . basename($directory);
        }
        return 'core_' . str_replace('/', '_', $directory);
    }
}
