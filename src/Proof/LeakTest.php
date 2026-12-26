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

namespace PluginProof\Proof;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Code\Literal;
use PluginProof\Entry\Kind;
use PluginProof\Finding\Finding;
use PluginProof\Flow\Schema;
use PluginProof\Flow\Step;

/**
 * Opens everything as different people and looks for data that should not be there.
 */
final class LeakTest
{
    /** @var Finding[] */
    public array $findings = [];

    /** @var string[] What the test could not see. */
    public array $gaps = [];

    public int $requests = 0;

    public function __construct(private readonly Analysis $analysis, private readonly Site $site)
    {
    }

    public function run(): void
    {
        $this->site->write('plan', $this->plan());
        $this->site->script('seed');
        $this->site->script('arguments');
        $this->site->script('probe');
        $this->judge($this->site->read('world'), $this->site->read('results'));
        $this->site->script('roundtrip');
        $this->compare($this->site->read('roundtrip'));
    }

    /**
     * Results of the copy with a backup and of the export and deletion.
     *
     * @param array<int|string, mixed> $trip
     */
    public function compare(array $trip): void
    {
        $rules = [
            'lost' => ['missing-backup', Finding::LOW, Finding::PROVEN, 'The rows of %s are missing in the copy of a course',
                'Add backup and restore classes, or say in the README that this data is left out on purpose.'],
            'mapping' => ['restore-mapping', Finding::MEDIUM, Finding::PROVEN,
                'After a restore, %s still points to the old course',
                'Set the new id with get_mappingid() or from the task.'],
            // A plugin may export the text of an answer instead of its key, so a person has to look.
            'export' => ['privacy-export', Finding::LOW, Finding::SUSPECTED,
                'The export of personal data does not contain the stored value of %s',
                'Export this field in export_user_data(), if it is not there in another form.'],
            // Text can stay on purpose when it no longer belongs to a person, but then the row must not name them.
            'delete' => ['privacy-delete', Finding::MEDIUM, Finding::PROVEN,
                'After the deletion of personal data, %s is still there',
                'Remove or clear this field in delete_data_for_user().'],
        ];
        $rules['files'] = ['privacy-delete', Finding::LOW, Finding::SUSPECTED,
            'After the deletion of personal data, a file that the person uploaded is still in the area %s',
            'Call delete_area_files() for this area, if it holds files of single people.'];
        foreach ($rules as $key => [$rule, $severity, $level, $message, $advice]) {
            foreach (is_array($trip[$key] ?? null) ? $trip[$key] : [] as $place) {
                $place = (string) $place;
                $text = sprintf($message, $place);
                $this->findings[] = new Finding($rule, $severity, $level, 'db/install.xml', 1, $text, $place, [], $advice);
            }
        }
        foreach (is_array($trip['notes'] ?? null) ? $trip['notes'] : [] as $note) {
            $this->gaps[] = (string) $note;
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function plan(): array
    {
        $plugin = $this->analysis->plugin;
        $pages = [];
        $services = [];
        $areas = [];
        foreach ($this->analysis->entries as $entry) {
            if ($entry->kind === Kind::Page || $entry->kind === Kind::Ajax) {
                $path = substr($this->site->directory($plugin), strlen('/var/www/html'));
                $path = (string) preg_replace('~^/public~', '', $path);
                $pages[] = ['name' => $entry->name, 'path' => "$path/{$entry->file()}",
                    'parameters' => $this->parameters($entry)];
            } elseif ($entry->kind === Kind::WebService) {
                $services[] = $entry->name;
            } elseif ($entry->kind === Kind::Files) {
                $areas = [...$areas, ...$this->areas($entry->units)];
            }
        }
        return [
            'component' => $plugin->component,
            'type' => $plugin->type(),
            'name' => $plugin->name(),
            'tables' => array_keys((new Schema($plugin))->tables()),
            'choices' => (new Choices($this->analysis->code))->all(),
            'pages' => $pages,
            'services' => $services,
            'areas' => array_values(array_unique($areas)),
        ];
    }

    /**
     * Parameters that a page reads, with their types.
     *
     * @return array<string, array{type: string, required: bool}>
     */
    private function parameters(\PluginProof\Entry\EntryPoint $entry): array
    {
        $result = [];
        foreach ($this->analysis->guards->reached($entry) as $unit) {
            foreach ($this->analysis->calls->calls($unit) as $call) {
                if (!$call->isFunction('required_param', 'optional_param')) {
                    continue;
                }
                $name = $this->analysis->code->constant($call->argument(0), $unit->class);
                $isRequired = $call->name === 'required_param';
                $type = $call->argument($isRequired ? 1 : 2);
                if (is_string($name) && $name !== 'sesskey') {
                    $result[$name] = [
                        'type' => $type instanceof Node\Expr\ConstFetch ? $type->name->toString() : '',
                        'required' => $isRequired || ($result[$name]['required'] ?? false),
                    ];
                }
            }
        }
        return $result;
    }

    /**
     * Names that the function for downloads compares with.
     *
     * @param \PluginProof\Code\Unit[] $units
     * @return string[]
     */
    private function areas(array $units): array
    {
        $names = [];
        foreach ($units as $unit) {
            foreach ((new NodeFinder())->findInstanceOf($unit->statements, Node\Scalar\String_::class) as $text) {
                $isOwn = $text->value === $this->analysis->plugin->component;
                if (!$isOwn && preg_match('/^[a-z][a-z_]{2,48}$/', $text->value)) {
                    $names[] = $text->value;
                }
            }
        }
        return array_slice(array_values(array_unique($names)), 0, 15);
    }

    /**
     * @param array<int|string, mixed> $world
     * @param array<int|string, mixed> $results
     */
    public function judge(array $world, array $results): void
    {
        $markers = is_array($world['markers'] ?? null) ? $world['markers'] : [];
        $opened = [];
        $reasons = [];
        $proven = [];
        $leaks = [];
        foreach ($results as $result) {
            if (!is_array($result)) {
                continue;
            }
            $this->requests++;
            $entry = (string) $result['entry'];
            $opened[$entry] = ($opened[$entry] ?? false) || !$result['refused'];
            // What the owner of the data gets says more than the refusal of a stranger.
            if ($result['refused'] && in_array($result['role'], ['student', 'admin'], true)) {
                $reasons[$entry][$result['role']] ??= (string) $result['reason'];
            }
            foreach ($result['markers'] as $id) {
                $marker = $markers[$id] ?? null;
                if ($marker === null) {
                    continue;
                }
                $role = (string) $result['role'];
                $verdict = Audience::judge($marker['kind'], $marker['owner'], $role);
                if ($verdict !== null) {
                    if ($verdict[1] === Finding::PROVEN) {
                        $proven[$entry][$marker['place']] = true;
                    }
                    $leaks[$entry][$verdict[1]][$verdict[0]][$marker['place']][$role] ??= (string) $result['path'];
                }
                if (in_array($id, $result['live'], true)) {
                    $leaks[$entry]['live'][Finding::MEDIUM][$marker['place']][$role] ??= (string) $result['path'];
                }
            }
        }
        foreach ($leaks as $entry => $levels) {
            foreach ($levels as $level => $severities) {
                foreach ($severities as $severity => $places) {
                    foreach ($places as $place => $roles) {
                        // One finding for each place is enough, with the clearest case.
                        if ($level === Finding::SUSPECTED && isset($proven[$entry][$place])) {
                            continue;
                        }
                        $this->add($entry, $level, $severity, $place, $roles);
                    }
                }
            }
        }
        foreach (array_keys($opened, false, true) as $entry) {
            $reason = $reasons[$entry]['student'] ?? $reasons[$entry]['admin'] ?? null;
            $reason = $reason === null ? '' : " ($reason)";
            $this->gaps[] = "$entry refused every request, so nothing is known about it$reason";
        }
        foreach (is_array($world['notes'] ?? null) ? $world['notes'] : [] as $note) {
            $this->gaps[] = (string) $note;
        }
    }

    /**
     * @param array<string, string> $roles Address of the request by role.
     */
    private function add(string $entry, string $level, string $severity, string $place, array $roles): void
    {
        $steps = [];
        foreach ($roles as $role => $path) {
            $steps[] = new Step(Audience::ROLES[$role] . ": $path", '', 0);
        }
        $file = $this->fileOf($entry);
        $first = Audience::ROLES[array_key_first($roles) ?? 'visitor'];
        if ($level === 'live') {
            $this->findings[] = new Finding(
                'live-markup',
                $severity,
                Finding::PROVEN,
                $file[0],
                $file[1],
                "Markup that is stored in $place becomes a part of the page $entry",
                "$entry $place",
                $steps,
                'Escape the text with s() or {{ }}, or clean it with format_text() without the option noclean.'
            );
            return;
        }
        $this->findings[] = new Finding(
            'leak',
            $severity,
            $level,
            $file[0],
            $file[1],
            "$first gets $place from $entry, and it belongs to somebody else",
            "$entry $place",
            $steps,
            $level === Finding::PROVEN ? 'Check on the server who asks and to whom the data belongs.'
                : 'Find out whether this is meant to be public.'
        );
    }

    /**
     * @return array{string, int}
     */
    private function fileOf(string $name): array
    {
        foreach ($this->analysis->entries as $entry) {
            if ($entry->name === $name || ($entry->kind === Kind::Files && str_starts_with($name, 'file area '))) {
                return [$entry->file(), $entry->line()];
            }
        }
        return ['version.php', 1];
    }
}
