<?php
// PluginProof, a security scanner for Moodle plugins.
//
// Copyright 2026 Nexterday (https://github.com/nexterday)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version. It comes without any warranty.
// See the LICENSE file for details.

declare(strict_types=1);

/**
 * Copies the course with a backup, then exports and deletes the data of one person, and looks for what is wrong afterwards.
 */

require(__DIR__ . '/start.php');
require_once($CFG->dirroot . '/backup/util/includes/backup_includes.php');
require_once($CFG->dirroot . '/backup/util/includes/restore_includes.php');

/**
 * Both round trips.
 */
class pluginproof_roundtrip {
    /** @var array<string, array<int, string>> */
    public array $result = ['lost' => [], 'mapping' => [], 'export' => [], 'delete' => [], 'files' => [], 'notes' => []];

    /**
     * @param array<string, mixed> $plan
     * @param array<string, mixed> $world
     */
    public function __construct(private array $plan, private array $world) {
    }

    public function backup(): void {
        global $DB, $CFG;
        $admin = get_admin()->id;
        $before = [];
        foreach ($this->plan['tables'] as $table) {
            $before[$table] = (int) $DB->get_field_sql("SELECT COALESCE(MAX(id), 0) FROM {{$table}}");
        }
        $controller = new backup_controller(backup::TYPE_1COURSE, $this->world['ids']['course'][0], backup::FORMAT_MOODLE,
            backup::INTERACTIVE_NO, backup::MODE_GENERAL, $admin);
        $controller->execute_plan();
        $file = $controller->get_results()['backup_destination'];
        $controller->destroy();
        $file->extract_to_pathname(get_file_packer('application/vnd.moodle.backup'), "$CFG->tempdir/backup/pluginproof");
        $course = restore_dbops::create_new_course('Copy', 'COPY', $DB->get_field_sql('SELECT MIN(id) FROM {course_categories}'));
        $controller = new restore_controller('pluginproof', $course, backup::INTERACTIVE_NO, backup::MODE_GENERAL, $admin,
            backup::TARGET_NEW_COURSE);
        $controller->execute_precheck();
        $controller->execute_plan();
        $controller->destroy();
        foreach ($this->plan['tables'] as $table) {
            $this->compare($table, $before[$table], (int) $course);
        }
    }

    private function compare(string $table, int $last, int $course): void {
        global $DB;
        $columns = array_keys($DB->get_columns($table));
        $rows = $DB->get_records_select($table, 'id > ?', [$last]);
        $isOfCourse = array_intersect(['course', 'courseid', 'cmid', $this->plan['name'], $this->plan['name'] . 'id'], $columns) !== [];
        if ($rows === []) {
            if ($isOfCourse && $last > 0) {
                $this->result['lost'][] = $table;
            }
            return;
        }
        foreach ($rows as $row) {
            foreach (['course', 'courseid'] as $name) {
                if (!empty($row->$name) && (int) $row->$name !== $course) {
                    $this->result['mapping'][] = "$table.$name";
                }
            }
            foreach (['cmid', 'coursemodule'] as $name) {
                $isHere = empty($row->$name) || $DB->record_exists('course_modules', ['id' => $row->$name, 'course' => $course]);
                if (!$isHere) {
                    $this->result['mapping'][] = "$table.$name";
                }
            }
            foreach ([$this->plan['name'], $this->plan['name'] . 'id'] as $name) {
                if ($this->plan['type'] === 'mod' && !empty($row->$name)
                        && !$DB->record_exists($this->plan['name'], ['id' => $row->$name, 'course' => $course])) {
                    $this->result['mapping'][] = "$table.$name";
                }
            }
        }
    }

    public function privacy(): void {
        global $DB;
        $component = $this->plan['component'];
        $user = core_user::get_user($this->world['ids']['user'][0]);
        $own = [];
        foreach ($this->world['markers'] as $id => $marker) {
            if ($marker['kind'] === 'personal' && $marker['owner'] === 'student') {
                $own[$id] = $marker['place'];
            }
        }
        $manager = new \core_privacy\manager();
        $all = $manager->get_contexts_for_userid((int) $user->id);
        $approved = new \core_privacy\local\request\contextlist_collection((int) $user->id);
        foreach ($all as $list) {
            if ($list->get_component() === $component) {
                $approved->add_contextlist(new \core_privacy\local\request\approved_contextlist($user, $component,
                    $list->get_contextids()));
            }
        }
        if ($approved->count() === 0) {
            if ($own !== []) {
                $this->result['notes'][] = 'The privacy provider names no context for the test data, so export and deletion '
                    . 'could not be tried';
            }
            return;
        }
        $path = $manager->export_user_data($approved);
        $text = '';
        $archive = new ZipArchive();
        if ($archive->open($path) === true) {
            for ($number = 0; $number < $archive->numFiles; $number++) {
                $text .= $archive->getFromIndex($number);
            }
        }
        foreach ($own as $id => $place) {
            if (!str_contains($text, $id)) {
                $this->result['export'][] = $place;
            }
        }
        $uploaded = fn(): array => $DB->get_fieldset_sql("SELECT DISTINCT filearea FROM {files}
            WHERE component = ? AND userid = ? AND filename <> '.' AND filesize > 0", [$component, $user->id]);
        $manager->delete_data_for_user($approved);
        $this->result['files'] = $uploaded();
        foreach ($this->plan['tables'] as $table) {
            foreach ($DB->get_records($table) as $row) {
                preg_match_all('/ppm\d{4}q/', (string) json_encode($row), $match);
                foreach (array_intersect_key($own, array_flip($match[0])) as $place) {
                    $this->result['delete'][] = $place;
                }
            }
        }
    }
}

$test = new pluginproof_roundtrip(pluginproof_read('plan'), pluginproof_read('world'));
\core\session\manager::set_user(get_admin());
foreach (['backup' => 'The backup', 'privacy' => 'The export or deletion of personal data'] as $method => $what) {
    try {
        $test->$method();
    } catch (Throwable $error) {
        $test->result['notes'][] = "$what stopped with an error: " . $error->getMessage();
    }
}
pluginproof_write('roundtrip', array_map(static fn(array $list): array => array_values(array_unique($list)), $test->result));
