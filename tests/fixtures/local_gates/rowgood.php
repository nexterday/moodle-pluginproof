<?php
require('../../config.php');
$course = required_param('course', PARAM_INT);
$entry = required_param('entry', PARAM_INT);
require_login($course);
require_capability('local/gates:view', context_course::instance($course));
$row = $DB->get_record('local_gates_entry', ['id' => $entry]);
if ((int) $row->courseid !== $course) {
    throw new moodle_exception('invalidrecord');
}
echo format_text($row->body);
