<?php
require('../../config.php');
$course = required_param('course', PARAM_INT);
$action = optional_param('action', '', PARAM_ALPHA);
$back = optional_param('back', '/', PARAM_URL);
$home = optional_param('home', '/', PARAM_LOCALURL);
require_login($course);
require_capability('local/gates:edit', context_course::instance($course));
require_capability('local/gates:missing', context_course::instance($course)); // BAD unknown-capability
if ($action === 'clear') {
    $DB->delete_records('local_gates_entry', ['courseid' => $course]); // BAD missing-sesskey
    redirect($back); // BAD open-redirect
}
if ($action === 'clean') {
    require_sesskey();
    $DB->delete_records('local_gates_entry', ['courseid' => $course]);
    redirect(new moodle_url($home));
}
switch ($action) {
    case 'reset':
        if (!confirm_sesskey()) {
            throw new moodle_exception('invalidsesskey');
        }
        $DB->set_field('local_gates_entry', 'body', '', ['courseid' => $course]);
        break;
}
