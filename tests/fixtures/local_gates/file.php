<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
readfile($CFG->dataroot . '/' . required_param('name', PARAM_RAW)); // BAD unsafe-path
readfile($CFG->dataroot . '/' . required_param('good', PARAM_FILE));
