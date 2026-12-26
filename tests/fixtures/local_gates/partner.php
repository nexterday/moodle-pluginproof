<?php
require('../../config.php');
$token = get_config('local_gates', 'token');
$sent_token = required_param('token', PARAM_ALPHANUM);
if ($token !== $sent_token) {
    header('HTTP/1.1 401 Unauthorized');
    die;
}
echo json_encode($DB->get_records('local_gates_entry'));
