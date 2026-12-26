<?php
require('../../config.php');
require_login();
require_capability('local/gates:view', context_course::instance(required_param('course', PARAM_INT)));
$page = $DB->get_record('local_gates_entry', ['id' => required_param('page', PARAM_INT)]); // BAD foreign-row
local_gates_print($page);
function local_gates_print($page) {
    echo format_text($page->body);
}
