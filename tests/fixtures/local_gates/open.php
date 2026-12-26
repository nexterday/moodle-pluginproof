<?php // BAD missing-login
require('../../config.php');
$DB->set_field('local_gates_entry', 'body', '', ['id' => 1]);
