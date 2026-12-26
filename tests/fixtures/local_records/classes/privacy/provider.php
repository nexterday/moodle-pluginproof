<?php
namespace local_records\privacy;
class provider {
    private const TABLE = 'local_records_mark';
    public static function get_metadata($collection) { // BAD privacy-delete BAD privacy-export
        $collection->add_database_table(self::TABLE, ['userid' => 'privacy:metadata:mark'], 'privacy:metadata:mark');
        $collection->add_database_table('local_records_kept', ['userid' => 'privacy:metadata:mark'], 'privacy:metadata:mark');
        return $collection;
    }
    public static function export_user_data($list) {
        global $DB;
        return $DB->get_records(self::TABLE, ['userid' => $list->get_user()->id]);
    }
    public static function delete_data_for_user($list) {
        global $DB;
        $DB->delete_records(self::TABLE, ['userid' => $list->get_user()->id]);
    }
}
