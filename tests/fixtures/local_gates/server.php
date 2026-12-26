<?php
require('../../config.php');
require_login();
echo $_SERVER['QUERY_STRING']; // BAD xss-html
