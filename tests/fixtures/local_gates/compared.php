<?php
require('../../config.php');
$course = required_param('course', PARAM_INT);
$entry = required_param('entry', PARAM_INT);
$second = required_param('second', PARAM_INT);
$board = required_param('board', PARAM_INT);
require_login($course);
require_capability('local/gates:view', context_course::instance($course));
function local_gates_belongs($entryid, $board) {
    global $DB;
    $DB->get_record('local_gates_entry', ['id' => $entryid, 'board' => $board], '*', MUST_EXIST);
}
local_gates_belongs($entry, $board);
$DB->get_record('local_gates_entry', ['id' => $second, 'board' => $board]);
echo format_text($DB->get_field('local_gates_entry', 'body', ['id' => $entry]));
echo format_text($DB->get_field('local_gates_entry', 'body', ['id' => $second])); // BAD foreign-row
