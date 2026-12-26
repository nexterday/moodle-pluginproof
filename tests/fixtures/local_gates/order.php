<?php
require('../../config.php');
require_login();
$order = optional_param('order', 'asc', PARAM_TEXT);
if (!in_array(strtolower($order), ['asc', 'desc'])) {
    throw new moodle_exception('invalidorder', 'local_gates');
}
$DB->get_records_sql("SELECT * FROM {local_gates_entry} ORDER BY id $order");
$other = optional_param('other', 'asc', PARAM_TEXT);
$DB->get_records_sql("SELECT * FROM {local_gates_entry} ORDER BY id $other"); // BAD sql-injection
