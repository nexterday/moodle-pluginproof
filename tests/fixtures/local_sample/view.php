<?php
require(__DIR__ . '/../../config.php');
use local_sample\local\access;
$access = access::for_course(required_param('id', PARAM_INT));
$access->store('x');
