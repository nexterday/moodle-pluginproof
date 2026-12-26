<?php // BAD missing-capability
require('../../config.php');
require_login();
$q = optional_param('q', '', PARAM_RAW);
$t = optional_param('t', '', PARAM_TEXT);
$n = optional_param('n', 0, PARAM_INT);
echo $q; // BAD xss-html
echo s($q);
echo $n;
echo '<a title="' . $t . '">x</a>'; // BAD xss-html
echo '<a title="' . s($t) . '">x</a>';
echo "<b>{$t}</b>";
echo format_text($q);
echo html_writer::div($q); // BAD xss-html
echo html_writer::div(s($q), '', ['data-q' => $q]);
$sort = optional_param('sort', '', PARAM_RAW);
$DB->get_records_sql("SELECT * FROM {local_leaky_note} ORDER BY $sort"); // BAD sql-injection
if (!in_array($sort, ['title', 'id'], true)) {
    $sort = 'id';
}
$DB->get_records_sql("SELECT * FROM {local_leaky_note} ORDER BY $sort");
$DB->get_records_sql('SELECT * FROM {local_leaky_note} WHERE title = ?', [$q]);
$mode = optional_param('mode', '', PARAM_RAW);
if (!preg_match('/^[a-z]+$/', $mode)) {
    throw new moodle_exception('invalid');
}
echo $mode;
$loose = optional_param('loose', '', PARAM_RAW);
if (preg_match('/^[a-z]/', $loose)) {
    echo $loose; // BAD xss-html
}
$text = $q;
if ($n) {
    $text = s($q);
}
echo $text; // BAD xss-html
$both = $n ? s($q) : format_string($q);
echo $both;
$DB->insert_record('local_leaky_note', (object) ['title' => $q, 'body' => $q, 'clean' => format_text($q), 'state' => 'open']);
$renderer = $PAGE->get_renderer('local_leaky');
echo $renderer->list_notes();
$widget = new \local_leaky\output\card($DB->get_record('user', ['id' => $n]), $q);
echo $OUTPUT->render($widget);
$PAGE->requires->js_call_amd('local_leaky/show', 'init', [['label' => $q, 'count' => $n]]);
$list = array_map(static fn($x) => s($x), [$q]);
echo implode(', ', $list);
echo implode(', ', [$q]); // BAD xss-html
