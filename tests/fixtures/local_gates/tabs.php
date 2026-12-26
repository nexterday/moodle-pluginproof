<?php // BAD missing-login
require('../../config.php');
$DB->delete_records('local_gates_entry', ['courseid' => $gate->id]);
$gate->tell();
