<?php
require('../../config.php');
require_login();
function local_gates_colour(string $colour): string {
    return preg_match('/\A(?:#[0-9a-fA-F]{6}|[a-zA-Z]+)\z/D', $colour) === 1 ? $colour : '';
}
$colour = optional_param('colour', '', PARAM_RAW);
echo '<p style="color: ' . local_gates_colour($colour) . '">';
echo '<p style="color: ' . $colour . '">'; // BAD xss-html
$mode = optional_param('mode', '', PARAM_RAW);
if (@$mode == 'HTML') {
    echo $mode;
}
