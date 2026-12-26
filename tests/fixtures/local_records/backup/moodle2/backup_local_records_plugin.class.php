<?php
class backup_local_records_plugin extends backup_local_plugin {
    protected function define_course_plugin_structure() {
        $own = new backup_nested_element('own_mark', ['id'], ['courseid', 'userid']);
        return new backup_nested_element('mark', ['id'], ['courseid', 'userid', 'graderid']);
    }
}
