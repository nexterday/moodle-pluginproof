<?php
require('../../config.php');
require_login();
class local_leaky_choice extends moodleform {
    protected function definition() {
        $this->_form->addElement('select', 'driver', 'Driver', ['a' => 'A']);
        $this->_form->addElement('text', 'title', 'Title');
        $this->_form->setType('title', PARAM_RAW);
    }
}
$data = (new local_leaky_choice())->get_data();
$data->place = 'here';
echo $data->driver;
echo get_string('done', 'local_leaky', $data);
echo get_string('named', 'local_leaky', $data); // BAD xss-html
