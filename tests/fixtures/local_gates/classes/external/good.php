<?php
namespace local_gates\external;
class good extends \core_external\external_api {
    public static function execute($courseid, $id) {
        global $DB, $USER;
        ['courseid' => $courseid, 'id' => $id] = self::validate_parameters(self::execute_parameters(), ['courseid' => $courseid, 'id' => $id]);
        $context = \context_course::instance($courseid);
        self::validate_context($context);
        require_capability('local/gates:view', $context);
        return $DB->get_record('local_gates_entry', ['id' => $id, 'courseid' => $courseid, 'userid' => $USER->id])->id;
    }
}
