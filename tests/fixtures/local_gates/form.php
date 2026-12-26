<?php
require('../../config.php');
require_login();
$text = optional_param('text', '', PARAM_RAW);
$form = new \local_gates\note_form();
if ($data = $form->get_data()) {
    echo $text; // BAD xss-html
}
