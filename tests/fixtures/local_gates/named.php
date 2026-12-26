<?php // BAD missing-login
require('../../config.php');
if (!is_siteadmin(required_param('user', PARAM_INT))) {
    die;
}
$DB->delete_records('local_gates_entry', ['courseid' => SITEID]);
