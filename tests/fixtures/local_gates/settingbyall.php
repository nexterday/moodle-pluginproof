<?php // BAD missing-capability
require('../../config.php');
$id = required_param('courseid', PARAM_INT);
require_login($id);
require_sesskey();
set_config('lastcourse', $id, 'local_gates');
echo (int) $USER->id;
