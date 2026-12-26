<?php
require('../../config.php');
$board = \local_gates\board::load(required_param('id', PARAM_INT));
$board->require_view();
require_capability('local/gates:manage', context_system::instance());
require_sesskey();
$board->get_post()->remove();
