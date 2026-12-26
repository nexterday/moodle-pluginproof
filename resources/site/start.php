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
 * Beginning of all scripts that run on the throwaway site.
 */

define('CLI_SCRIPT', true);
require('/var/www/html/config.php');

// These scripts change data. They must never run on a site that somebody uses.
if (empty($CFG->pluginproof_run) || $CFG->pluginproof_run !== getenv('PLUGINPROOF_RUN')) {
    fwrite(STDERR, "This site was not made by PluginProof.\n");
    exit(2);
}

/**
 * @return array<string, mixed>
 */
function pluginproof_read(string $name): array {
    return json_decode((string) file_get_contents("/tmp/pluginproof/$name.json"), true, 512, JSON_THROW_ON_ERROR);
}

/**
 * @param array<int|string, mixed> $data
 */
function pluginproof_write(string $name, array $data): void {
    file_put_contents("/tmp/pluginproof/$name.json", json_encode($data, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
}
