<?php
require('../../config.php');
is_siteadmin() || die;
$DB->delete_records('local_gates_entry', ['courseid' => SITEID]);
