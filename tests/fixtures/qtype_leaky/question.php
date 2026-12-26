<?php
class qtype_leaky_question extends question_graded_automatically {
    public function get_expected_data() {
        return ['answer' => PARAM_RAW, 'choice' => PARAM_INT, 'text' => PARAM_TEXT];
    }
}
