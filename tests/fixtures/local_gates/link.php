<?php
require('../../config.php');
require_login();
require_capability('local/gates:view', context_system::instance());
$token = optional_param('token', '', PARAM_ALPHANUM);
if (optional_param('action', '', PARAM_ALPHA) === 'unsubscribe' && \local_gates\mail::knows($USER->id, $token)) {
    unset_config('secret', 'local_gates'); // BAD missing-sesskey
}
