<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
$id = required_param('id', PARAM_INT);
$confirm = optional_param('confirm', 0, PARAM_BOOL);
$entry = $DB->get_record('local_gates_entry', ['id' => $id], '*', MUST_EXIST);
if (!$confirm) {
    echo $OUTPUT->header();
    echo $OUTPUT->confirm(get_string('delete'), new moodle_url('asked.php', ['id' => $id, 'confirm' => 1]), 'public.php');
    echo $OUTPUT->footer();
    exit;
}
$DB->delete_records('local_gates_entry', ['id' => $entry->id]); // BAD missing-sesskey
