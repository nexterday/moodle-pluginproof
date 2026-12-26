<?php // BAD missing-login
require('../../config.php');
$token = get_config('local_gates', 'token');
if ($token === required_param('token', PARAM_ALPHANUM)) {
    echo 'valid';
}
$DB->delete_records('local_gates_entry', ['courseid' => 2]);
