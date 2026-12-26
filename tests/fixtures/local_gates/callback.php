<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
$names = array_map('', [optional_param('name', '', PARAM_TEXT)]);
$names = array_filter($names, 'strlen');
echo count($names);
