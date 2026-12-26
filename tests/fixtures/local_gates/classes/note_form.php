<?php
namespace local_gates;
class note_form extends \moodleform {
    protected function definition() {
        $this->_form->addElement('text', 'text', 'text');
        $this->_form->setType('text', PARAM_RAW);
    }
}
