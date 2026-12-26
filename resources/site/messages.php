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
 * Runs the tasks of the plugin and notes who got which marker in a message or mail.
 */

require(__DIR__ . '/start.php');

/**
 * Collects what was sent.
 */
class pluginproof_messages {
    /** @var array<int, array<string, mixed>> */
    public array $results = [];

    /** @var string[] */
    public array $notes = [];

    /** @var array<int, string> */
    private array $roles = [];

    /** @var array<string, string> */
    private array $addresses = [];

    /** @var array<string, int> Last number that was read, by table. */
    private array $seen = ['notifications' => 0, 'messages' => 0];

    /**
     * @param array<string, array{int, string}> $people
     */
    public function __construct(private string $component, array $people) {
        foreach ($people as $role => [$id, $address]) {
            $this->roles[$id] = $role;
            $this->addresses[strtolower($address)] = $role;
        }
    }

    public function tasks(): void {
        global $DB;
        foreach (\core\task\manager::load_default_scheduled_tasks_for_component($this->component) as $task) {
            $this->execute($task);
        }
        // Tasks that were queued by the pages and by the tasks above.
        $tried = [];
        for ($round = 0; $round < 3; $round++) {
            foreach ($DB->get_records('task_adhoc', [], 'id', '*', 0, 100) as $record) {
                $task = \core\task\manager::adhoc_task_from_record($record);
                if ($task && $task->get_component() === $this->component && !isset($tried[$record->id])) {
                    $tried[$record->id] = true;
                    $this->execute($task);
                }
            }
        }
    }

    private function execute(\core\task\task_base $task): void {
        $name = '\\' . get_class($task);
        \core\session\manager::set_user(get_admin());
        ob_start();
        try {
            $task->execute();
        } catch (Throwable $error) {
            $this->notes[] = "The task $name stopped with an error: " . $error->getMessage();
        } finally {
            ob_end_clean();
        }
        $this->collect($name);
    }

    /**
     * Everything that was sent since the last time.
     */
    public function collect(string $entry): void {
        global $DB;
        foreach ($DB->get_records_select('notifications', 'id > ?', [$this->seen['notifications']], 'id') as $row) {
            $this->seen['notifications'] = (int) $row->id;
            $this->note($entry, $this->roles[$row->useridto] ?? '', "notification $row->eventtype", (string) json_encode($row));
        }
        foreach ($DB->get_records_select('messages', 'id > ?', [$this->seen['messages']], 'id') as $row) {
            $this->seen['messages'] = (int) $row->id;
            $members = $DB->get_fieldset_select('message_conversation_members', 'userid', 'conversationid = ? AND userid <> ?',
                [$row->conversationid, $row->useridfrom]);
            foreach ($members as $member) {
                $this->note($entry, $this->roles[$member] ?? '', 'message', (string) json_encode($row));
            }
        }
        foreach (glob('/tmp/pluginproof/mail/*') ?: [] as $file) {
            $mail = (string) file_get_contents($file);
            unlink($file);
            $text = $mail . quoted_printable_decode($mail);
            // Parts and attachments in base64.
            preg_match_all('~(?:^[A-Za-z0-9+/=]{20,}\r?\n?)+~m', $mail, $parts);
            foreach ($parts[0] as $part) {
                $text .= base64_decode((string) preg_replace('/\s/', '', $part));
            }
            preg_match('/^To:\s*(.*(?:\r?\n[ \t].*)*)/mi', $mail, $to);
            preg_match_all('/[\w.+-]+@[\w.-]+/', $to[1] ?? '', $addresses);
            foreach (array_unique($addresses[0]) as $address) {
                $this->note($entry, $this->addresses[strtolower($address)] ?? '', 'mail', $text);
            }
        }
    }

    private function note(string $entry, string $role, string $path, string $text): void {
        if ($role === '' || !preg_match_all('/ppm\d{4}q/', $text, $found)) {
            return;
        }
        $this->results[] = ['entry' => $entry, 'role' => $role, 'path' => $path, 'refused' => false, 'reason' => '',
            'markers' => array_values(array_unique($found[0])), 'live' => []];
    }
}

$test = new pluginproof_messages(pluginproof_read('plan')['component'], pluginproof_read('world')['people']);
$test->collect('messages');
$test->tasks();
pluginproof_write('messages', ['results' => $test->results, 'notes' => $test->notes]);
