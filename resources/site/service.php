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
 * Calls a web service with the session of a person. Exists on the throwaway site only.
 */

define('AJAX_SCRIPT', true);
require(__DIR__ . '/config.php');

if (empty($CFG->pluginproof_run) || $CFG->pluginproof_run !== getenv('PLUGINPROOF_RUN')) {
    die();
}
$name = required_param('name', PARAM_ALPHANUMEXT);
$arguments = json_decode(required_param('arguments', PARAM_RAW), true);
header('Content-Type: application/json');
echo json_encode(\core_external\external_api::call_external_function($name, $arguments, false));
