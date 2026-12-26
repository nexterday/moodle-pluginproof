<?php
require('../../config.php');
require_login();
require_capability('local/gates:manage', context_system::instance());
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $DB->insert_record('local_gates_entry', ['board' => 2]); // BAD missing-sesskey
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_sesskey();
    $DB->insert_record('local_gates_entry', ['board' => 3]);
}
