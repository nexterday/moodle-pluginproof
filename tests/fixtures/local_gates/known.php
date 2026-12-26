<?php
require('../../config.php');
require_login();
$all = \core_plugin_manager::instance()->get_plugins();
$name = required_param('name', PARAM_RAW);
$other = required_param('other', PARAM_RAW);
$plugins = $all->get_all();
if (!array_key_exists($name, $plugins)) {
    throw new moodle_exception('unknown');
}
echo $name; // BAD xss-html
$plugins[$other]->load();
echo $other; // BAD xss-html
