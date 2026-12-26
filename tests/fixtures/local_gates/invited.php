<?php
require('../../config.php');
$token = required_param('token', PARAM_ALPHANUM);
require_login();
$entry = $DB->get_record('local_gates_entry', ['token' => $token], '*', MUST_EXIST);
if (confirm_sesskey()) {
    $DB->set_field('local_gates_entry', 'board', 1, ['id' => $entry->id]);
}
