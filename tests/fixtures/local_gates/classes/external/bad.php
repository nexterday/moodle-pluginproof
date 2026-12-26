<?php
namespace local_gates\external;
class bad extends \core_external\external_api {
    public static function execute($courseid) { // BAD service-context BAD service-parameters
        global $DB, $USER;
        return $DB->count_records('local_gates_entry', ['courseid' => $courseid, 'userid' => $USER->id]);
    }
}
