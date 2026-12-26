<?php
// No login required here, everybody may read an entry.
require('../../config.php');
$entry = $DB->get_record('local_gates_entry', ['id' => required_param('entry', PARAM_INT)]); // BAD foreign-row
echo isloggedin() ? s($entry->body) : '';
