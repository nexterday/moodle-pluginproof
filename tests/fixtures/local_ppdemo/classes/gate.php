<?php
namespace local_ppdemo;

/**
 * Checks for the pages.
 */
class gate {
    public static function own(\stdClass $note): \context {
        global $USER;
        require_login($note->courseid);
        if ($note->userid != $USER->id) {
            throw new \moodle_exception('nopermissions', 'error', '', '');
        }
        return \context_course::instance($note->courseid);
    }

    /**
     * A test looks after this check.
     */
    public static function tested(int $courseid): int {
        global $DB;
        require_capability('local/ppdemo:manage', \context_course::instance($courseid));
        return $DB->count_records('local_ppdemo_note', ['courseid' => $courseid]);
    }

    /**
     * The test of this one uses an administrator only.
     */
    public static function untested(int $courseid): int {
        global $DB;
        require_capability('local/ppdemo:manage', \context_course::instance($courseid));
        return $DB->count_records('local_ppdemo_note', ['courseid' => $courseid]);
    }
}
