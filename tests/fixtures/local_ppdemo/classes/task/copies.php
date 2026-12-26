<?php
namespace local_ppdemo\task;

/**
 * No fault: the writer gets a copy of the own note.
 */
class copies extends \core\task\scheduled_task {
    public function get_name() {
        return 'Copies of notes';
    }

    public function execute() {
        global $DB;
        foreach ($DB->get_records('local_ppdemo_note') as $note) {
            $user = \core_user::get_user($note->userid);
            email_to_user($user, \core_user::get_noreply_user(), 'Your note', $note->body);
        }
    }
}
