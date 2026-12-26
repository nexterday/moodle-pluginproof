<?php // BAD missing-login
// No login needed here, the list is public.
require('../../config.php');
echo s($DB->get_field('local_gates_entry', 'body', ['id' => 1]));
