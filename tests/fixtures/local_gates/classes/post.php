<?php
namespace local_gates;

class post {
    public function require_view() {
        return true;
    }

    public function remove() {
        global $DB;
        $DB->delete_records('local_gates_item', ['id' => 1]);
    }
}
