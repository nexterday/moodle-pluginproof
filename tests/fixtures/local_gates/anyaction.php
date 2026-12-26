<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
$action = optional_param('gatesaction', '', PARAM_ALPHA) ?: optional_param('action', '', PARAM_ALPHA);
if ($action !== '') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        throw new moodle_exception('invalidrequest');
    }
    require_sesskey();
}
if ($action === 'clear') {
    $confirm = optional_param('confirm', 0, PARAM_BOOL);
    if (!$confirm) {
        redirect(new moodle_url('/local/gates/public.php'));
    }
    unset_config('name', 'local_gates');
}
$command = optional_param('command', '', PARAM_ALPHA);
if ($command !== '') {
    echo s($command);
}
if ($command === 'delete') {
    unset_config('command', 'local_gates'); // BAD missing-sesskey
}
