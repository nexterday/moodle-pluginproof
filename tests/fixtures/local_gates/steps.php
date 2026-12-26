<?php
require('../../config.php');
$row = $DB->get_record('local_gates_item', ['id' => required_param('itemid', PARAM_INT)]);
$context = context_course::instance($row->courseid);
require_login($row->courseid);
require_capability('local/gates:manage', $context);
$action = optional_param('action', 'view', PARAM_ALPHA);
if ($action == 'create') {
    if (!confirm_sesskey()) {
        throw new moodle_exception('invalidsesskey');
    }
}
switch ($action) {
    case 'create':
        $DB->insert_record('local_gates_item', (object) ['name' => 'x']);
        break;
    case 'remove':
        $DB->delete_records('local_gates_item', ['id' => $row->id]); // BAD missing-sesskey
        break;
}
