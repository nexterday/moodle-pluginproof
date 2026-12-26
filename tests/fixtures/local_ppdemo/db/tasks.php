<?php
defined('MOODLE_INTERNAL') || die();
$tasks = [
    ['classname' => \local_ppdemo\task\digest::class, 'minute' => '0', 'hour' => '2', 'day' => '*', 'month' => '*',
        'dayofweek' => '*'],
    ['classname' => \local_ppdemo\task\remind::class, 'minute' => '0', 'hour' => '3', 'day' => '*', 'month' => '*',
        'dayofweek' => '*'],
    ['classname' => \local_ppdemo\task\copies::class, 'minute' => '0', 'hour' => '4', 'day' => '*', 'month' => '*',
        'dayofweek' => '*'],
];
