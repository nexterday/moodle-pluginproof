<?php
require('../../config.php');
require_login();
$text = optional_param('text', '', PARAM_RAW);
echo $OUTPUT->render_from_template('local_gates/label', [
    'text' => $text,
    'good' => "aria-label='" . s($text) . "'",
    'bad' => "aria-label='" . $text . "'",
]);
