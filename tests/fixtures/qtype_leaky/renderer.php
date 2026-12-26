<?php
class qtype_leaky_renderer extends qtype_renderer {
    public function formulation_and_controls(question_attempt $qa, question_display_options $options) {
        $answer = $qa->get_last_qt_var('answer', '');
        $output = html_writer::tag('textarea', s($answer), ['name' => $qa->get_qt_field_name('answer')]);
        $output .= html_writer::tag('textarea', $answer, ['rows' => 5]); // BAD xss-html
        $output .= html_writer::div($qa->get_last_qt_var('choice'));
        $output .= html_writer::div($qa->get_last_qt_var('_order'));
        $data = $qa->get_last_qt_data();
        $output .= html_writer::div($data['answer']); // BAD xss-html
        return $output;
    }
}
