<?php
require('../../config.php');
require_login();
require_capability('local/gates:view', context_system::instance());
$token = get_config('local_gates', 'token');
if (optional_param('action', '', PARAM_ALPHA) === 'forget') {
    unset_config('secret', 'local_gates'); // BAD missing-sesskey
}
