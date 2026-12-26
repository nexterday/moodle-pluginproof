<?php
require('../../config.php');
$course = required_param('course', PARAM_INT);
require_login($course);
$context = context_course::instance($course);
require_capability('local/gates:view', $context);
$group = groups_get_course_group(get_course($course), true);
$users = get_enrolled_users($context, '', $group);
$rows = $DB->get_records('local_gates_entry', ['courseid' => $course]);
