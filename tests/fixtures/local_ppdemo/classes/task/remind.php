<?php
namespace local_ppdemo\task;

/**
 * Fault: people of all courses get the notes of everybody.
 */
class remind extends \core\task\scheduled_task {
    public function get_name() {
        return 'Reminders';
    }

    public function execute() {
        global $DB;
        foreach ($DB->get_records('local_ppdemo_note') as $note) {
            foreach (get_users(true, '', true) as $user) {
                $message = new \core\message\message();
                $message->component = 'local_ppdemo';
                $message->name = 'note';
                $message->userfrom = \core_user::get_noreply_user();
                $message->userto = $user;
                $message->subject = 'A new note';
                $message->fullmessage = $note->body;
                $message->fullmessageformat = FORMAT_PLAIN;
                $message->fullmessagehtml = '';
                $message->smallmessage = 'A new note';
                $message->notification = 1;
                message_send($message);
            }
        }
        // The tests after this one need the notes.
        $DB->delete_records('local_ppdemo_note');
    }
}
