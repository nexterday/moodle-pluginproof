<?php
namespace local_leaky\external;
use core_external\{external_api, external_function_parameters, external_multiple_structure, external_single_structure, external_value};
class get extends external_api {
    public static function execute_parameters() {
        return new external_function_parameters(['q' => new external_value(PARAM_RAW, 'Text')]);
    }
    public static function execute($q) { // BAD service-context
        global $DB;
        ['q' => $q] = self::validate_parameters(self::execute_parameters(), ['q' => $q]);
        $notes = [];
        foreach ($DB->get_records('local_leaky_note') as $note) {
            $notes[] = ['id' => $note->id, 'title' => $note->title, 'name' => format_string($note->title)];
        }
        return ['notes' => $notes, 'text' => $q];
    }
    public static function execute_returns() {
        return new external_single_structure([
            'notes' => new external_multiple_structure(new external_single_structure([
                'id' => new external_value(PARAM_INT), 'title' => new external_value(PARAM_RAW), 'name' => new external_value(PARAM_RAW),
            ])),
            'text' => new external_value(PARAM_TEXT),
        ]);
    }
}
