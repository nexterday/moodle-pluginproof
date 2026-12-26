<?php
// Fault: the page is clean when it arrives, and a script turns the text into markup.
require('../../config.php');
$note = $DB->get_record('local_ppdemo_note', ['id' => required_param('noteid', PARAM_INT)], '*', MUST_EXIST);
$context = \local_ppdemo\gate::own($note);
$PAGE->set_context($context);
$PAGE->set_url('/local/ppdemo/later.php');
echo $OUTPUT->header();
echo '<div id="ppdemo-remark">', s($note->remark), '</div>';
echo '<script>const box = document.getElementById("ppdemo-remark"); box.innerHTML = box.textContent;</script>';
echo $OUTPUT->footer();
