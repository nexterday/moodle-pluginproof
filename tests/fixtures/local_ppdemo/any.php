<?php
// Fault: everybody with an account reads every note.
require('../../config.php');
require_login();
$note = $DB->get_record('local_ppdemo_note', ['id' => required_param('noteid', PARAM_INT)], '*', MUST_EXIST);
$PAGE->set_context(context_system::instance());
$PAGE->set_url('/local/ppdemo/any.php');
echo $OUTPUT->header(), s($note->body), $OUTPUT->footer();
