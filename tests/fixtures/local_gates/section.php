<?php
require('../../config.php');
require_login();
$section = optional_param('section', null, PARAM_RAW);
$other = optional_param('other', null, PARAM_RAW);
if ($section && !preg_match('/^[0-9]+_[0-9]+$/', $section)) {
    $section = null;
}
if ($other && !preg_match('/[0-9]+/', $other)) {
    $other = null;
}
function local_gates_address($page, $type = LOCAL_GATES_LINK) {
    if ($type == LOCAL_GATES_LIST) {
        return $page;
    }
    return s($page);
}
echo "<b>$section</b>";
echo "<b>$other</b>"; // BAD xss-html
echo '<b>' . local_gates_address($other) . '</b>';
echo '<b>' . local_gates_address($other, LOCAL_GATES_LIST) . '</b>'; // BAD xss-html
