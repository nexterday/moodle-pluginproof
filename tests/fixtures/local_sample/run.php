<?php
define('CLI_SCRIPT', true);
require('../../config.php');
$DB->delete_records('local_sample');
