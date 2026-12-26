<?php
namespace local_sample\local;
abstract class base {
    public function store(string $text): void {
        global $DB;
        $DB->insert_record('local_sample', ['text' => $text]);
    }
}
