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
