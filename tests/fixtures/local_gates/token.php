<?php
require('../../config.php');
require_login();
$action = required_param('action', PARAM_ALPHA);
if ($action === 'token' && confirm_sesskey()) {
    $DB->delete_records('local_gates_entry', ['userid' => $USER->id]);
}
function local_gates_set(): void {
    global $DB, $USER;
    if (!\local_gates\keys::valid_token('result', required_param('token', PARAM_RAW))) {
        return;
    }
    $DB->set_field('local_gates_entry', 'body', '', ['userid' => $USER->id]);
}
if ($action === 'set') {
    local_gates_set();
}
