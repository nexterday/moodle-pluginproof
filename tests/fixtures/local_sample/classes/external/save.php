<?php
namespace local_sample\external;
use core_external\external_api;
class save extends external_api {
    public static function execute(int $id) {
        $context = \context_course::instance($id);
        self::validate_context($context);
        if (has_capability('local/sample:view', $context)) {
            (new \local_sample\local\access())->store('a');
        }
    }
    public static function open() {
    }
}
