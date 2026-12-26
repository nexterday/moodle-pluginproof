<?php
require('../../config.php');
$course = required_param('course', PARAM_INT);
require_login($course);
$context = context_course::instance($course);
require_capability('local/gates:view', $context);
$users = get_enrolled_users($context); // BAD missing-groups
$rows = $DB->get_records('local_gates_entry', ['courseid' => $course]); // BAD missing-groups
$mine = $DB->get_records('local_gates_entry', ['courseid' => $course, 'userid' => $USER->id]);
$parts = $DB->get_records('local_gates_entry', ['noteid' => 5]);
$shared = $DB->get_records('local_gates_entry', ['courseid' => 0]);
$latest = $DB->get_records_sql('SELECT * FROM {local_gates_entry} WHERE courseid = ? ORDER BY id', [$course]); // BAD missing-groups
$kinds = $DB->get_records_sql('SELECT * FROM {local_gates_entry} WHERE noteid = ? ORDER BY id', [5]);
$grades = grade_get_grades($course, 'mod', 'quiz', 1); // BAD hidden-grade
