<?php
require('../../config.php');
require_login();

class local_gates_host {
    public static function valid($host) {
        return strlen($host) < 200 && (bool) preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/i', $host);
    }
    public static function loose($host) {
        return strlen($host) < 200 && (bool) preg_match('/^[a-z0-9.-]+/i', $host);
    }
}

$host = (string) ($_COOKIE['host'] ?? '');
echo local_gates_host::valid($host) ? strtolower($host) : '';
echo local_gates_host::loose($host) ? strtolower($host) : ''; // BAD xss-html
$good = local_gates_host::valid($host);
$text = optional_param('text', '', PARAM_RAW);
echo $good ? $text : s($text); // BAD xss-html
