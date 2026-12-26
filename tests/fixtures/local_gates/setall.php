<?php
require('../../config.php');
$name = required_param('name', PARAM_TEXT);
require_login();
require_capability('local/gates:manage', context_system::instance());
set_config('name', $name, 'local_gates'); // BAD missing-sesskey
redirect(new moodle_url('/local/gates/public.php'));
