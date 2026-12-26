<?php
namespace local_gates\output;
use html_writer;
class course_renderer extends \core_course_renderer {
    protected function frontpage_remote_host($host) { // BAD outdated-renderer
        $output = html_writer::start_tag('div', ['class' => 'remotehost']);
        $output .= html_writer::tag('h3', html_writer::link($host['url'], get_string('remotehost', 'mnet')));
        $output .= html_writer::tag('span', (int) $host['count'] . ' ' . get_string('courses'));
        return $output . html_writer::end_tag('div');
    }
    protected function frontpage_remote_course(\stdClass $course) {
        $output = html_writer::start_tag('div') . html_writer::link('/', format_string($course->fullname));
        return $output . html_writer::tag('p', get_string('summary')) . html_writer::end_tag('div');
    }
}
