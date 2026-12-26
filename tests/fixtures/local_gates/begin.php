<?php
$id = required_param('id', PARAM_INT);
require_login($id);
