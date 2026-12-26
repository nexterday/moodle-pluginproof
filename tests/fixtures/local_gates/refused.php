<?php
require('../../config.php');
require_login();
require_capability('local/gates:view', context_system::instance());
$remove = optional_param('remove', 0, PARAM_INT);
$error = '';
if ($remove) {
    if (!confirm_sesskey(optional_param('sesskey', '-', PARAM_RAW))) {
        $error = 'Please try again';
    } else if ($remove < 0) {
        $error = 'Wrong number';
    } else {
        $DB->delete_records('local_gates_entry', ['userid' => $USER->id]);
    }
}
if (optional_param('delete', 0, PARAM_INT)) {
    $DB->delete_records('local_gates_entry', ['userid' => $USER->id]); // BAD missing-sesskey
}
$class = '\\local_gates\\form\\' . optional_param('type', 'a', PARAM_ALPHA);
$editform = new $class();
if (optional_param('action', '', PARAM_ALPHA) && ($data = $editform->get_data())) {
    $DB->update_record('local_gates_entry', $data);
}
