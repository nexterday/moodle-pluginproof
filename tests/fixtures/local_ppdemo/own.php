<?php
// No fault: only the writer reads the note, and a wrong kind stops the page.
require('../../config.php');
$note = $DB->get_record('local_ppdemo_note', ['id' => required_param('noteid', PARAM_INT)], '*', MUST_EXIST);
$context = \local_ppdemo\gate::own($note);
$PAGE->set_context($context);
$PAGE->set_url('/local/ppdemo/own.php');
$title = match ($note->kind) {
    'plain' => 'Plain note',
    'long' => 'Long note',
};
echo $OUTPUT->header(), $title, s($note->body), $OUTPUT->footer();
