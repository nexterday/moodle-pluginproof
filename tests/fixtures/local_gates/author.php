<?php // BAD missing-capability
require('../../config.php');
$id = required_param('courseid', PARAM_INT);
require_login($id);
require_sesskey();
$DB->insert_record('local_gates_rule', ['courseid' => $id, 'name' => 'New', 'usermodified' => $USER->id]);
echo 'Saved';
