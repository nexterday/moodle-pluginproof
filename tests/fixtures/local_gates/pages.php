<?php
require('../../config.php');
require_login();
function local_gates_require_view($page) {
    require_capability('local/gates:view', context_course::instance($page->courseid));
}
function local_gates_show($page) {
    echo s($page->body);
}
$context = context_course::instance(required_param('course', PARAM_INT));
$page = $DB->get_record('local_gates_entry', ['id' => required_param('page', PARAM_INT)]);
local_gates_require_view($page);
