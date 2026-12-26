<?php
namespace local_gates\external;
class handed extends \core_external\external_api {
    public static function execute($name) { // BAD service-context
        global $DB;
        $params = self::validate_parameters(self::execute_parameters(), ['name' => $name]);
        return \core_enrol_external::get_users_courses($DB->get_field('user', 'id', ['username' => $params['name']]));
    }
}
