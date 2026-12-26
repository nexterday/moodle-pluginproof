<?php
require('../../config.php');
$forum = \mod_other\forum::load(required_param('id', PARAM_INT));
$forum->require_view();
echo $DB->count_records('local_gates_entry');
