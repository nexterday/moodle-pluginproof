<?php // BAD missing-capability
require('../../config.php');
require_login();
$chunk = $DB->get_record('local_gates_chunk', ['id' => required_param('id', PARAM_ALPHANUM)], '*', MUST_EXIST);
if (optional_param('action', '', PARAM_ALPHA) === 'next') {
    $DB->set_field('local_gates_chunk', 'place', 1, ['id' => $chunk->id]); // BAD missing-sesskey
}
