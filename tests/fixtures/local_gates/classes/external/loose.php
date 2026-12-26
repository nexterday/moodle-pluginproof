<?php
namespace local_gates\external;
class loose extends \core_external\external_api {
    public static function execute($courseid) { // BAD service-context
        global $DB, $USER;
        $params = self::validate_parameters(self::execute_parameters(), ['courseid' => $courseid]);
        return $DB->count_records('local_gates_entry', ['courseid' => $params['courseid'], 'userid' => $USER->id]);
    }
}
