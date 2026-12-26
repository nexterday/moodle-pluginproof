<?php
require('../../config.php');
require_login();
$action = optional_param('action', '', PARAM_ALPHA);
$url = optional_param('url', '', PARAM_URL);
if ($action === 'ask') {
    echo $OUTPUT->confirm('Sure?', '/', '/');
    $url = local_gates_only_here($url);
    redirect($url);
}
function local_gates_only_here($url) {
    return '/local/gates/index.php';
}
class local_gates_opening {
    public static function confirm($a, $b, $c) {
        global $DB;
        $DB->delete_records('local_gates_entry');
        $DB->delete_records('local_gates_item');
    }
}
