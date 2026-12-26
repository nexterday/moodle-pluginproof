<?php // BAD missing-capability
require('../../config.php');
require_login();
$action = optional_param('action', '', PARAM_ALPHA);
if ($action === 'clear') {
    $DB->delete_records('local_gates_entry'); // BAD missing-sesskey
    $DB->delete_records('local_gates_item');
}
$name = required_param('name', PARAM_RAW);
echo $OUTPUT->render_from_template('local_gates/script', ['name' => $name]);
