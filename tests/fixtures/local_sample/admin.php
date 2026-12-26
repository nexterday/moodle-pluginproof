<?php
require_once('../../config.php');
require_once($CFG->libdir . '/adminlib.php');
admin_externalpage_setup('local_sample_admin');
$form = new \local_sample\form\edit();
if ($data = $form->get_data()) {
    set_config('a', $data->a, 'local_sample');
}
