<?php
require('../../config.php');
require_login();
if (function_exists('some_new_function')) {
    some_new_function();
} else {
    user_preference_allow_ajax_update('a', PARAM_INT);
}
if ($CFG->branch < 403) {
    user_preference_allow_ajax_update('b', PARAM_INT);
}
