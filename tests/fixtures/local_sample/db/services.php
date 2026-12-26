<?php
$functions = [
    'local_sample_save' => ['classname' => 'local_sample\external\save', 'type' => 'write', 'ajax' => true],
    'local_sample_public' => ['classname' => local_sample\external\save::class, 'methodname' => 'open',
        'type' => 'read', 'loginrequired' => false],
    'local_sample_gone' => ['classname' => 'local_sample\external\gone', 'type' => 'read'],
];
