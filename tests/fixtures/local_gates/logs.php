<?php
require('../../config.php');
require_login();
mtrace('Key: ' . get_config('local_gates', 'apikey')); // BAD secret-in-log
mtrace(get_config('local_gates', 'apikey') ? 'Key is set' : 'No key');
\local_gates\event\sent::create(['other' => ['token' => get_config('local_gates', 'token')]])->trigger(); // BAD secret-in-log
