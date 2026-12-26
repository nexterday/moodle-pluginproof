<?php
// Fault: the text of the note runs in the browser.
require('../../config.php');
$note = $DB->get_record('local_ppdemo_note', ['id' => required_param('noteid', PARAM_INT)], '*', MUST_EXIST);
$context = \local_ppdemo\gate::own($note);
$PAGE->set_context($context);
$PAGE->set_url('/local/ppdemo/live.php');
echo $OUTPUT->header(), $note->remark, $OUTPUT->footer();
