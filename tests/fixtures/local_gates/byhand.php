<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
$key = optional_param('sesskey', '', PARAM_RAW);
if (optional_param('remove', 0, PARAM_INT)) {
    if ($key != sesskey()) {
        redirect(new moodle_url('/local/gates/byhand.php'));
    }
    $DB->delete_records('local_gates_entry');
}
