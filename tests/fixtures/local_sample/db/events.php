<?php
$observers = [
    ['eventname' => '\core\event\course_deleted', 'callback' => '\local_sample\local\access::deleted'],
    ['eventname' => '\core\event\user_deleted', 'callback' => '\local_sample\local\access::deleted'],
];
