<?php
require('../../config.php');
require_login();
$early = optional_param('early', '', PARAM_RAW);
$back = optional_param('back', '', PARAM_RAW);
echo $early; // BAD xss-html
if (optional_param('go', 0, PARAM_INT)) {
    if (!confirm_sesskey()) {
        throw new moodle_exception('invalidsesskey');
    }
    echo $early; // BAD xss-html
    redirect($back); // BAD open-redirect
}
redirect($back); // BAD open-redirect
