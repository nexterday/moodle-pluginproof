<?php
require('../../config.php');
require_login();
function local_gates_validate_address($address) {
    if (!in_array($address, explode(',', get_config('local_gates', 'addresses')))) {
        throw new moodle_exception('invalidaddress', 'local_gates');
    }
}
$address = optional_param('address', '', PARAM_URL);
local_gates_validate_address($address);
redirect($address); // BAD open-redirect
