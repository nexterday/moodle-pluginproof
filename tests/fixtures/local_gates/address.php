<?php
require('../../config.php');
require_login();
$url = required_param('url', PARAM_RAW);
$other = required_param('other', PARAM_RAW);
if (strpos($url, 'http') === 0) {
    echo $OUTPUT->render_from_template('local_gates/address', ['checked' => $url, 'other' => $other]);
}
