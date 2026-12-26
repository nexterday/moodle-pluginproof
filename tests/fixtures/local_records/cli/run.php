<?php
define('CLI_SCRIPT', true);
require(__DIR__ . '/../../../config.php');
exec("ls $argv[1]");
