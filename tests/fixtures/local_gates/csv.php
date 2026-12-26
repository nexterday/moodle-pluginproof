<?php
require('../../config.php');
require_login();

class local_gates_csv {
    public static function begin(string $name): void {
        header("Content-Disposition: attachment; filename=$name.csv");
    }
    public static function page(): void {
        header('Content-Type: text/html; charset=utf-8');
    }
}

$text = required_param('text', PARAM_RAW);
if (optional_param('page', 0, PARAM_INT)) {
    local_gates_csv::page();
    echo $text; // BAD xss-html
}
local_gates_csv::begin('list');
echo $text;
