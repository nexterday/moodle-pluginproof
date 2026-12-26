<?php
namespace local_gates\task;
class tell extends \core\task\adhoc_task {
    public function execute() { // BAD task-recheck
        $user = \core_user::get_user($this->get_userid());
        email_to_user($user, $user, 'Report', 'All rows');
    }
}
