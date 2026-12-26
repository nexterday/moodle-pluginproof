<?php // BAD missing-login
require('../../config.php');
$row = $DB->get_record('local_gates_entry', ['code' => required_param('code', PARAM_ALPHANUM)], '*', MUST_EXIST);
echo s($row->body);
