<?php
require('../../config.php');
require_login();
require_capability('local/gates:view', context_system::instance());
// No sesskey: the payment service sends the browser back to this page.
if (optional_param('action', '', PARAM_ALPHA) === 'return') {
    unset_config('secret', 'local_gates'); // BAD missing-sesskey
}
