<?php
require('../../config.php');
$user = required_param('user', PARAM_INT);
$url = required_param('url', PARAM_URL);
if (required_param('authtoken', PARAM_ALPHANUM) != sha1($user . $url . $CFG->calendar_exportsalt)) {
    die('Wrong key');
}
echo $DB->count_records('local_gates_entry', ['userid' => $user]);
redirect($url);
