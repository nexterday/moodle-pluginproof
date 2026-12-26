<?php
namespace local_ppdemo\task;

/**
 * Fault: people of all courses get a mail with the remarks of everybody.
 */
class digest extends \core\task\scheduled_task {
    public function get_name() {
        return 'Digest';
    }

    public function execute() {
        global $DB;
        $text = implode("\n", $DB->get_fieldset_select('local_ppdemo_note', 'remark', ''));
        foreach (get_users(true, '', true) as $user) {
            email_to_user($user, \core_user::get_noreply_user(), 'Remarks', html_to_text($text), $text);
        }
    }
}
