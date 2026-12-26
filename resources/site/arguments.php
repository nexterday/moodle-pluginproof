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

/**
 * Lists the parameters of web services with their types.
 */

require(__DIR__ . '/start.php');

$result = [];
foreach (pluginproof_read('plan')['services'] as $name) {
    try {
        $info = \core_external\external_api::external_function_info($name);
        $parameters = [];
        foreach ($info->parameters_desc->keys as $key => $description) {
            $isValue = $description instanceof \core_external\external_value;
            $parameters[$key] = ['type' => $isValue ? $description->type : 'list',
                'required' => $description->required === VALUE_REQUIRED];
        }
        $result[$name] = ['type' => $info->type, 'parameters' => $parameters];
    } catch (Throwable) {
        continue;
    }
}
pluginproof_write('arguments', $result);
