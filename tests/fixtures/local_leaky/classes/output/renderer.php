<?php
namespace local_leaky\output;
class renderer extends \plugin_renderer_base {
    public function list_notes(): string {
        global $DB;
        $rows = [];
        foreach ($DB->get_records('local_leaky_note') as $note) {
            $rows[] = ['title' => $note->title, 'formatted' => format_string($note->title), 'body' => $note->body,
                'clean' => $note->clean, 'state' => $note->state, 'score' => $note->score,
                'plain' => format_string($note->title, true, ['escape' => false])];
        }
        return $this->render_from_template('local_leaky/list', ['rows' => $rows, 'hasrows' => true]);
    }
}
class report extends \table_sql {
    public function col_name($row): string {
        return $this->is_downloading() ? fullname($row) : s(fullname($row));
    }
    public function col_fullname($row): string {
        if ($this->is_downloading()) {
            return fullname($row);
        }
        return fullname($row); // BAD xss-html
    }
}
