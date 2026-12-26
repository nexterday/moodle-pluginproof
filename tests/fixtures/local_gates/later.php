<?php
require('../../config.php');
require_login();
$return = optional_param('return', '', PARAM_RAW);
$return = !empty($return) ? urldecode($return) : new moodle_url('/');
if (!$return) {
    $return = new moodle_url('/my/');
}
redirect($return); // BAD open-redirect
