<?php
require('../../config.php');
$id = optional_param('id', 0, PARAM_INT);
$d = optional_param('d', 0, PARAM_INT);
if ($id) {
    $course = get_course($id);
} else {
    $row = $DB->get_record('local_gates_entry', ['id' => $d]);
    $course = get_course($row->courseid);
}
require_login($course);
echo format_text($row->body);
