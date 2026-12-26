<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
if (optional_param('remove', 0, PARAM_INT)) {
    $url = new moodle_url('/local/gates/byhandbad.php', ['sesskey' => sesskey()]);
    $DB->delete_records('local_gates_entry'); // BAD missing-sesskey
}
