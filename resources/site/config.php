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
 * Settings of the throwaway site.
 */

unset($CFG);
global $CFG;
$CFG = new stdClass();
$CFG->dbtype = getenv('PLUGINPROOF_DBTYPE');
$CFG->dblibrary = 'native';
$CFG->dbhost = getenv('PLUGINPROOF_DB');
$CFG->dbname = 'moodle';
$CFG->dbuser = 'moodle';
$CFG->dbpass = getenv('PLUGINPROOF_PASSWORD');
$CFG->prefix = 'm_';
$CFG->dboptions = $CFG->dbtype === 'mariadb' ? ['dbcollation' => 'utf8mb4_unicode_ci'] : [];
$CFG->wwwroot = 'http://' . getenv('PLUGINPROOF_HOST');
$CFG->dataroot = '/var/www/moodledata';
$CFG->admin = 'admin';
$CFG->directorypermissions = 02777;
$CFG->phpunit_dataroot = '/var/www/phpunitdata';
$CFG->phpunit_prefix = 't_';
// PHP hands every mail to sendmail.sh, which writes it to a file. No mail leaves the container.
$CFG->noreplyaddress = 'noreply@example.com';
$CFG->debug = 32767;
$CFG->debugdisplay = 0;
$CFG->passwordpolicy = 0;
$CFG->pluginproof_run = getenv('PLUGINPROOF_RUN');

require_once(__DIR__ . '/lib/setup.php');
