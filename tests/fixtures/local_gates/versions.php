<?php
require('../../config.php');
require_login();
$isnew = class_exists('mod_quiz\\quiz_settings');
if (!$isnew) {
    quiz_update_sumgrades((object) ['id' => 1]);
}
quiz_update_grades((object) ['id' => 1]);
quiz_update_sumgrades((object) ['id' => 2]); // BAD removed-core

function local_gates_context($id) {
    if (class_exists('context_module')) {
        return context_module::instance($id);
    }
    return get_context_instance(CONTEXT_MODULE, $id);
}

require_capability('local/gates:shared', context_system::instance());
if (defined('quiz_attempt::FINISHED')) {
    echo quiz_attempt::FINISHED;
}
try {
    $PAGE->set_course($COURSE);
} catch (moodle_quiz_exception $e) {
    echo $e instanceof moodle_quiz_exception ? quiz_attempt::class : '';
}
echo quiz_attempt::OVERDUE; // BAD removed-core
chat_update_instance((object) ['id' => 1]);
