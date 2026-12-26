<?php
namespace local_ppdemo\privacy;

use core_privacy\local\metadata\collection;
use core_privacy\local\request\approved_contextlist;
use core_privacy\local\request\approved_userlist;
use core_privacy\local\request\contextlist;
use core_privacy\local\request\userlist;
use core_privacy\local\request\writer;

/**
 * Faults: the remark is neither exported nor deleted.
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \core_privacy\local\request\core_userlist_provider,
    \core_privacy\local\request\plugin\provider {
    public static function get_metadata(collection $collection): collection {
        $fields = [];
        foreach (['userid', 'body', 'remark'] as $name) {
            $fields[$name] = "privacy:metadata:local_ppdemo_note:$name";
        }
        return $collection->add_database_table('local_ppdemo_note', $fields, 'privacy:metadata:local_ppdemo_note');
    }

    public static function get_contexts_for_userid(int $userid): contextlist {
        $list = new contextlist();
        $sql = 'SELECT c.id FROM {context} c JOIN {local_ppdemo_note} n ON n.courseid = c.instanceid
                 WHERE c.contextlevel = :level AND n.userid = :userid';
        $list->add_from_sql($sql, ['level' => CONTEXT_COURSE, 'userid' => $userid]);
        return $list;
    }

    public static function get_users_in_context(userlist $userlist) {
        $userlist->add_from_sql('userid', 'SELECT userid FROM {local_ppdemo_note} WHERE courseid = :id',
            ['id' => $userlist->get_context()->instanceid]);
    }

    public static function export_user_data(approved_contextlist $contextlist) {
        global $DB;
        foreach ($contextlist->get_contexts() as $context) {
            $notes = $DB->get_records('local_ppdemo_note',
                ['courseid' => $context->instanceid, 'userid' => $contextlist->get_user()->id], '', 'id, body');
            writer::with_context($context)->export_data(['Notes'], (object) ['notes' => array_values($notes)]);
        }
    }

    public static function delete_data_for_all_users_in_context(\context $context) {
        global $DB;
        $DB->delete_records('local_ppdemo_note', ['courseid' => $context->instanceid]);
    }

    public static function delete_data_for_user(approved_contextlist $contextlist) {
        global $DB;
        foreach ($contextlist->get_contexts() as $context) {
            $DB->set_field('local_ppdemo_note', 'body', '',
                ['courseid' => $context->instanceid, 'userid' => $contextlist->get_user()->id]);
        }
    }

    public static function delete_data_for_users(approved_userlist $userlist) {
        global $DB;
        [$in, $params] = $DB->get_in_or_equal($userlist->get_userids(), SQL_PARAMS_NAMED);
        $DB->delete_records_select('local_ppdemo_note', "courseid = :course AND userid $in",
            $params + ['course' => $userlist->get_context()->instanceid]);
    }
}
