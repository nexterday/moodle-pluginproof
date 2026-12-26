<?php
class restore_local_records_plugin extends restore_local_plugin {
    public function process_mark($data) {
        global $DB;
        $data = (object) $data;
        $data->courseid = $this->task->get_courseid();
        $data->userid = $this->get_mappingid('user', $data->userid);
        $DB->insert_record('local_records_mark', $data); // BAD restore-mapping
    }
    public function process_kept($data) {
        global $DB;
        if ($this->task->is_samesite()) {
            $DB->insert_record('local_records_kept', $data);
        }
    }
}
