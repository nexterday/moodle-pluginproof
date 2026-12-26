<?php
require_once(dirname(__FILE__) . '/../../config.php');
require($CFG->dirroot . '/local/gates/begin.php');
echo $DB->count_records('local_gates_entry');
