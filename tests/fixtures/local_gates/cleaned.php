<?php
require('../../config.php');
require_login();
$text = optional_param('text', '', PARAM_CLEAN);
echo $text;
echo '<a title="' . $text . '">x</a>'; // BAD xss-html
$DB->get_records_sql("SELECT * FROM {local_gates_entry} WHERE body = '$text'"); // BAD sql-injection
echo $_SERVER['HTTP_REFERER']; // BAD xss-html
$raw = optional_param('raw', '', PARAM_RAW);
if (defined('PHPUNIT_TEST') && PHPUNIT_TEST) {
    echo $raw;
}
if (PHPUNIT_TEST) {
    echo $raw;
} else {
    echo $raw; // BAD xss-html
}
