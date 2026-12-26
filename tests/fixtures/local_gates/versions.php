<?php
require('../../config.php');
require_login();
$isnew = class_exists('mod_quiz\\quiz_settings');
if (!$isnew) {
    quiz_update_sumgrades((object) ['id' => 1]);
}
quiz_update_grades((object) ['id' => 1]);
quiz_update_sumgrades((object) ['id' => 2]); // BAD removed-core
