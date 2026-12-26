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
 * Fills the site with people, courses and marked data of the plugin.
 */

require(__DIR__ . '/start.php');
require_once($CFG->libdir . '/testing/generator/lib.php');
require_once($CFG->libdir . '/gradelib.php');
require_once($CFG->dirroot . '/course/lib.php');

/**
 * Makes the data and remembers who owns which marker.
 */
class pluginproof_seed {
    /** @var array<string, array<string, mixed>> */
    public array $markers = [];

    /** @var array<string, int[]> Ids by the name of a parameter or table. */
    public array $ids = [];

    /** @var string[] */
    public array $notes = [];

    /** @var array<string, stdClass> */
    public array $users = [];

    public testing_data_generator $generator;

    /** @var array<string, array<string, int>> Rows of the plugin by owner and table. */
    private array $rows = [];

    public function __construct(private string $component, private string $type, private string $name,
            /** @var array<string, array<int, string|int>> */ private array $choices) {
        $this->generator = new testing_data_generator();
    }

    public function marker(string $place, string $kind, string $owner = '', bool $markup = false): string {
        $id = sprintf('ppm%04dq', count($this->markers) + 1);
        $this->markers[$id] = ['place' => $place, 'kind' => $kind, 'owner' => $owner];
        // Every kind of cleaning removes onclick, so a living element with it was neither cleaned nor escaped.
        return $markup ? "<b data-pp=\"$id\" onclick=\"1\">$id</b>" : $id;
    }

    public function people(string $password): void {
        global $DB;
        $a = $this->generator->create_course(['fullname' => 'Course A', 'shortname' => 'A', 'groupmode' => SEPARATEGROUPS,
            'groupmodeforce' => 1, 'enablecompletion' => 1]);
        $b = $this->generator->create_course(['fullname' => 'Course B', 'shortname' => 'B']);
        $one = $this->generator->create_group(['courseid' => $a->id, 'name' => 'One']);
        $two = $this->generator->create_group(['courseid' => $a->id, 'name' => 'Two']);
        $people = [
            'student' => [$a, 'student', $one], 'peer' => [$a, 'student', $two], 'stranger' => [$b, 'student', null],
            'groupteacher' => [$a, 'teacher', $two], 'teacher' => [$a, 'editingteacher', null],
            'unenrolled' => [null, '', null], 'manager' => [null, 'manager', null],
        ];
        foreach ($people as $name => [$course, $role, $group]) {
            $user = $this->generator->create_user(['username' => "pp$name", 'password' => $password, 'firstname' => ucfirst($name),
                'lastname' => 'Test', 'email' => "$name@example.com"]);
            if ($course !== null) {
                $this->generator->enrol_user($user->id, $course->id, $role);
            } else if ($role !== '') {
                role_assign($DB->get_field('role', 'id', ['shortname' => $role]), $user->id, context_system::instance()->id);
            }
            if ($group !== null) {
                groups_add_member($group->id, $user->id);
            }
            $this->users[$name] = $user;
        }
        $this->users['admin'] = get_admin();
        // The empty site may come from an earlier run with another password.
        update_internal_user_password($this->users['admin'], $password);
        $this->ids['course'] = [(int) $a->id];
        $this->ids['group'] = [(int) $one->id];
        $this->ids['user'] = [(int) $this->users['student']->id];
        $this->ids['otherwise'] = [(int) $b->id];
        $this->ids['context'] = [context_course::instance($a->id)->id];
    }

    public function activities(): void {
        global $DB, $CFG;
        $course = $this->ids['course'][0];
        foreach (['assign', 'quiz'] as $module) {
            $record = $this->generator->create_module($module, ['course' => $course, 'name' => "Activity $module"]);
            $this->ids["cm_$module"] = [(int) $record->cmid];
            $this->ids[$module] = [(int) $record->id];
        }
        $this->ids['cm'] = $this->ids[$this->type === 'quizaccess' || $this->type === 'quiz' ? 'cm_quiz' : 'cm_assign'];
        if ($this->type === 'mod') {
            try {
                $shown = $this->generator->create_module($this->name, ['course' => $course, 'name' => 'Shown activity']);
                $this->ids['cm'] = [(int) $shown->cmid];
                $this->ids[$this->name] = [(int) $shown->id];
                $hidden = $this->marker('the name of a hidden activity', 'hidden');
                $this->generator->create_module($this->name, ['course' => $course, 'name' => $hidden, 'visible' => 0]);
            } catch (Throwable $error) {
                $this->notes[] = 'No activity could be made: ' . $error->getMessage();
            }
        }
        if ($this->type === 'block') {
            $this->ids['instance'] = [(int) $DB->insert_record('block_instances', (object) [
                'blockname' => $this->name, 'parentcontextid' => $this->ids['context'][0], 'showinsubcontexts' => 0,
                'requiredbytheme' => 0, 'pagetypepattern' => '*', 'defaultregion' => 'side-pre', 'defaultweight' => 0,
                'configdata' => '', 'timecreated' => time(), 'timemodified' => time(),
            ])];
        }
        $context = context_module::instance($this->ids['cm'][0]);
        $this->ids['modulecontext'] = [$context->id];
        $this->hiddenGrade($course);
        // Plugins may bring data that fits better than what can be guessed.
        $own = core_component::get_component_directory($this->component) . '/pluginproof.php';
        if (is_readable($own)) {
            (static function (pluginproof_seed $seed) use ($own): void {
                require($own);
            })($this);
        }
    }

    private function hiddenGrade(int $course): void {
        $item = $this->generator->create_grade_item(['courseid' => $course, 'itemname' => 'Hidden item', 'hidden' => 1]);
        $item = grade_item::fetch(['id' => $item->id]);
        $feedback = $this->marker('the feedback of a hidden grade', 'hiddengrade', 'student');
        $item->update_final_grade($this->users['student']->id, 77.125, 'pluginproof', $feedback, FORMAT_PLAIN);
    }

    /**
     * Settings with secrets, which only administrators may see.
     */
    public function secrets(): void {
        global $CFG;
        require_once($CFG->libdir . '/adminlib.php');
        \core\session\manager::set_user(get_admin());
        $walk = function ($node) use (&$walk): void {
            foreach ($node instanceof admin_category ? $node->get_children() : [] as $child) {
                $walk($child);
            }
            foreach ($node instanceof admin_settingpage ? (array) $node->settings : [] as $setting) {
                $isSecret = $setting instanceof admin_setting_configpasswordunmask
                    || preg_match('/(secret|password|apikey|token|privatekey)$/i', (string) $setting->name);
                if ($setting->plugin === $this->component && $isSecret) {
                    set_config($setting->name, $this->marker("the setting $setting->name", 'secret'), $this->component);
                }
            }
        };
        try {
            $walk(admin_get_root(true, true));
        } catch (Throwable $error) {
            $this->notes[] = 'The settings could not be read: ' . $error->getMessage();
        }
    }

    /**
     * One row for each owner in each table of the plugin.
     *
     * @param string[] $tables
     */
    public function tables(array $tables): void {
        global $DB;
        $filled = [];
        foreach (['student', 'peer', 'stranger'] as $owner) {
            // The second round fills references to tables that came later.
            foreach ([1, 2] as $round) {
                foreach ($tables as $table) {
                    if ($table === $this->name || ($round === 2 && !isset($this->rows[$owner][$table]))) {
                        continue;
                    }
                    try {
                        $row = $this->row($table, $owner, $round === 1);
                        if ($round === 1) {
                            $this->rows[$owner][$table] = (int) $DB->insert_record($table, (object) $row);
                            $filled[$table] = true;
                        } else if ($row !== []) {
                            $DB->update_record($table, (object) ($row + ['id' => $this->rows[$owner][$table]]));
                        }
                    } catch (Throwable) {
                        continue;
                    }
                }
            }
        }
        foreach ($tables as $table) {
            if (isset($this->rows['student'][$table])) {
                $this->ids[$table] = [$this->rows['student'][$table]];
            }
            if (!isset($filled[$table]) && $table !== $this->name && !$DB->record_exists($table, [])) {
                $this->notes[] = "The table $table stayed empty";
            }
        }
    }

    /**
     * @return array<string, mixed> With $all false only the references to other tables of the plugin.
     */
    private function row(string $table, string $owner, bool $all): array {
        global $DB;
        $columns = $DB->get_columns($table);
        $isPersonal = preg_grep('/^(user|student|owner|author|learner)(id)?$/', array_keys($columns)) !== [];
        $isOfCourse = array_intersect(['course', 'courseid', 'cmid', $this->name, $this->name . 'id'], array_keys($columns)) !== [];
        $row = [];
        foreach ($columns as $name => $column) {
            $reference = $this->reference($name, $owner);
            if ($reference !== null) {
                $row[$name] = $reference;
            }
            if (!$all || $name === 'id' || $reference !== null) {
                continue;
            }
            $value = $this->known($name, $owner);
            $choice = $this->choice($name, $column);
            if ($value !== null) {
                $row[$name] = $value;
            } else if ($choice !== null) {
                $row[$name] = $choice;
            } else if (in_array($column->meta_type, ['C', 'X'], true)) {
                $length = $column->meta_type === 'X' ? 10000 : (int) $column->max_length;
                if ($length >= 30 && !preg_match('/type|status|state|format|lang|hash|json|config|data$/', $name)) {
                    $kind = $isPersonal ? 'personal' : ($isOfCourse ? 'course' : 'site');
                    $row[$name] = $this->marker("$table.$name", $kind, $owner, $isPersonal && $length >= 60);
                } else if ($column->not_null && !$column->has_default) {
                    $row[$name] = preg_match('/json|config|data$/', $name) ? '{}' : substr($owner, 0, max(1, $length));
                }
            } else if ($column->not_null && !$column->has_default) {
                $row[$name] = preg_match('/^time|time$|date/', $name) ? time() - 60 : 1;
            }
        }
        return $row;
    }

    /**
     * A value that the code of the plugin knows, for fields that hold a kind or state.
     */
    private function choice(string $name, database_column_info $column): string|int|null {
        $isText = in_array($column->meta_type, ['C', 'X'], true);
        // Moodle gives required text fields an empty default, which is no real choice.
        $hasDefault = $column->has_default && (string) $column->default_value !== '';
        if ($hasDefault || ($isText && ($column->meta_type === 'X' || (int) $column->max_length > 100))) {
            return null;
        }
        foreach ($this->choices[$name] ?? [] as $value) {
            if ($isText ? is_string($value) && strlen($value) <= (int) $column->max_length : is_int($value)) {
                return $value;
            }
        }
        return null;
    }

    private function known(string $name, string $owner): ?int {
        $isStranger = $owner === 'stranger';
        return match (true) {
            preg_match('/^(user|student|owner|author|learner)(id)?$/', $name) === 1 => (int) $this->users[$owner]->id,
            preg_match('/^(usermodified|createdby|modifiedby|grader|graderid|teacherid)$/', $name) === 1
                => (int) $this->users['teacher']->id,
            in_array($name, ['course', 'courseid'], true) => $this->ids[$isStranger ? 'otherwise' : 'course'][0],
            in_array($name, ['cmid', 'cm', 'coursemodule', 'coursemoduleid'], true) => $isStranger ? 0 : $this->ids['cm'][0],
            $name === 'contextid' => $isStranger ? context_course::instance($this->ids['otherwise'][0])->id
                : $this->ids[in_array($this->type, ['mod', 'quizaccess'], true) ? 'modulecontext' : 'context'][0],
            $name === 'groupid' => $owner === 'student' ? $this->ids['group'][0] : 0,
            in_array($name, [$this->name, $this->name . 'id', 'quiz', 'quizid', 'assign', 'assignid', 'assignment'], true)
                => $this->ids[str_starts_with($name, 'assign') ? 'assign' : preg_replace('/id$/', '', $name)][0] ?? null,
            default => null,
        };
    }

    /**
     * The row of another table of the plugin that a field such as "entryid" points to.
     */
    private function reference(string $name, string $owner): ?int {
        if (!preg_match('/^(\w{3,}?)id$/', $name, $match)) {
            return null;
        }
        foreach ($this->rows[$owner] ?? [] as $table => $id) {
            if (preg_match('/_' . $match[1] . '(s|es)?$/', $table)) {
                return $id;
            }
        }
        return null;
    }

    /**
     * A file in each file area that the plugin serves.
     *
     * @param string[] $areas
     * @return array<int, array{string, string}> Address and marker.
     */
    public function files(array $areas): array {
        $result = [];
        $type = in_array($this->type, ['mod', 'quizaccess'], true) ? 'modulecontext' : 'context';
        foreach ($areas as $area) {
            $itemid = 0;
            foreach ($this->rows['student'] ?? [] as $table => $id) {
                $itemid = str_contains($table, rtrim($area, 's')) ? $id : $itemid;
            }
            $marker = $this->marker("a file in the area $area", 'file', 'student');
            get_file_storage()->create_file_from_string(['contextid' => $this->ids[$type][0], 'component' => $this->component,
                'filearea' => $area, 'itemid' => $itemid, 'filepath' => '/', 'filename' => 'test.txt',
                'userid' => $this->users['student']->id], $marker);
            $result[] = ["/pluginfile.php/{$this->ids[$type][0]}/$this->component/$area/$itemid/test.txt", $area];
        }
        return $result;
    }
}

$plan = pluginproof_read('plan');
$seed = new pluginproof_seed($plan['component'], $plan['type'], $plan['name'], $plan['choices']);
$seed->people(getenv('PLUGINPROOF_PASSWORD'));
$seed->activities();
$seed->secrets();
$seed->tables($plan['tables']);
$files = $seed->files($plan['areas']);
purge_all_caches();
pluginproof_write('world', ['markers' => $seed->markers, 'ids' => $seed->ids, 'notes' => $seed->notes, 'files' => $files,
    'people' => array_map(static fn(stdClass $user): array => [(int) $user->id, $user->email], $seed->users)]);
