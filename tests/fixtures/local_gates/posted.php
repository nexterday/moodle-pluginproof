<?php
require('../../config.php');
require_login();
require_capability('local/gates:view', context_system::instance());
function local_gates_error($text) {
    echo s($text);
    die();
}
if (($form = data_submitted()) && !confirm_sesskey()) {
    local_gates_error('session');
}
if (optional_param('delete', 0, PARAM_BOOL)) {
    $DB->delete_records('local_gates_entry', ['board' => 1]); // BAD missing-sesskey
}
