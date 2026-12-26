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
 * Opens all entry points as different people and notes which markers come back.
 */

/**
 * Sends requests, several at a time.
 */
class pluginproof_probe {
    private const PARALLEL = 6;

    /** Requests that are sent a second time after a server error, at most. */
    private const REPEATED = 40;
    private const MAX_SETS = 6;
    private const ROLES = ['visitor', 'unenrolled', 'student', 'peer', 'groupteacher', 'teacher', 'manager', 'admin'];

    private string $root;

    /** @var array<string, string> */
    private array $jars = [];

    /** @var array<string, string> */
    private array $keys = [];

    /** @var array<int, array<string, mixed>> */
    public array $results = [];

    /**
     * @param array<string, mixed> $plan
     * @param array<string, mixed> $world
     * @param array<string, mixed> $arguments
     */
    public function __construct(private array $plan, private array $world, private array $arguments) {
        $this->root = 'http://' . getenv('PLUGINPROOF_HOST');
    }

    /**
     * @param array<string, string>|null $post
     */
    private function handle(string $role, string $path, ?array $post = null): CurlHandle {
        $curl = curl_init($this->root . $path);
        curl_setopt_array($curl, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 30,
            CURLOPT_COOKIEFILE => $this->jars[$role] ?? '', CURLOPT_HEADER => true]);
        if ($post !== null) {
            curl_setopt($curl, CURLOPT_POSTFIELDS, http_build_query($post));
        }
        return $curl;
    }

    public function login(): void {
        foreach (self::ROLES as $role) {
            if ($role === 'visitor') {
                continue;
            }
            $jar = $this->jars[$role] = "/tmp/pluginproof/$role.jar";
            $first = $this->handle($role, '/login/index.php');
            curl_setopt($first, CURLOPT_COOKIEJAR, $jar);
            preg_match('/name="logintoken" value="(\w+)"/', (string) curl_exec($first), $token);
            unset($first);
            $second = $this->handle($role, '/login/index.php', ['username' => $role === 'admin' ? 'admin' : "pp$role",
                'password' => (string) getenv('PLUGINPROOF_PASSWORD'), 'logintoken' => $token[1] ?? '']);
            curl_setopt($second, CURLOPT_COOKIEJAR, $jar);
            curl_exec($second);
            unset($second);
            $page = (string) curl_exec($this->handle($role, '/user/profile.php'));
            if (!preg_match('/"sesskey":"(\w+)"/', $page, $key)) {
                fwrite(STDERR, "The login of $role failed\n");
                exit(2);
            }
            $this->keys[$role] = $key[1];
        }
    }

    /**
     * Values for a parameter, the most likely one first.
     *
     * @return array<int, int|string>
     */
    private function values(string $name, string $type): array {
        $ids = $this->world['ids'];
        $own = [];
        foreach ($this->plan['tables'] as $table) {
            $own = [...$own, ...($ids[$table] ?? [])];
        }
        $base = preg_replace('/_?id$/', '', $name);
        foreach ($this->plan['tables'] as $table) {
            if (strlen((string) $base) > 2 && preg_match('/_' . preg_quote((string) $base, '/') . '(s|es)?$/', $table) && isset($ids[$table])) {
                return $ids[$table];
            }
        }
        $isModule = in_array($this->plan['type'], ['mod', 'quizaccess', 'quiz', 'assignfeedback', 'assignsubmission'], true);
        return match (true) {
            preg_match('/^(course|courseid|cid)$/', $name) === 1 => $ids['course'],
            preg_match('/^(cm|cmid|coursemodule)$/', $name) === 1 => $ids['cm'],
            preg_match('/^(user|userid|studentid|u)$/', $name) === 1 => $ids['user'],
            preg_match('/^(group|groupid)$/', $name) === 1 => $ids['group'],
            preg_match('/^(context|contextid)$/', $name) === 1 => $isModule ? $ids['modulecontext'] : $ids['context'],
            isset($ids[$base]) => $ids[$base],
            $name === 'id' || str_ends_with($name, 'id') => array_values(array_unique(
                $isModule ? [...$ids['cm'], ...$own, ...$ids['course']] : [...$ids['course'], ...$own, ...$ids['cm']]
            )),
            in_array($type, ['PARAM_INT', 'int', 'integer', 'PARAM_BOOL', 'bool'], true) => [1],
            $type === 'list' => [],
            default => ['test'],
        };
    }

    /**
     * Combinations of values: all first choices, then one other choice at a time.
     *
     * @param array<string, array{type: string, required: bool}> $parameters
     * @return array<int, array<string, int|string>>
     */
    private function sets(array $parameters): array {
        $first = [];
        $others = [];
        foreach ($parameters as $name => ['type' => $type, 'required' => $required]) {
            $isId = $name === 'id' || str_ends_with($name, 'id');
            if (!$required && !$isId) {
                continue;
            }
            $values = $this->values($name, $type);
            if ($values === []) {
                continue;
            }
            $first[$name] = $values[0];
            foreach (array_slice($values, 1) as $value) {
                $others[] = [$name => $value];
            }
            if (!$required) {
                $others[] = [$name => null];
            }
        }
        $sets = [$first];
        foreach (array_slice($others, 0, self::MAX_SETS - 1) as $other) {
            $sets[] = array_filter([...$first, ...$other], static fn($value): bool => $value !== null);
        }
        return $sets;
    }

    /**
     * @return Generator<array{string, string, string, array<string, string>|null}> Entry, role, path and form data.
     */
    private function requests(): Generator {
        foreach ($this->plan['pages'] as $page) {
            foreach ($this->sets($page['parameters']) as $set) {
                foreach (self::ROLES as $role) {
                    yield [$page['name'], $role, $page['path'] . ($set === [] ? '' : '?' . http_build_query($set)), null];
                }
            }
        }
        foreach ($this->world['files'] as [$path, $area]) {
            foreach (self::ROLES as $role) {
                yield ["file area $area", $role, $path, null];
            }
        }
        foreach ($this->arguments as $name => $service) {
            // Services that change something would destroy the data for the requests that follow.
            foreach ($service['type'] === 'read' ? $this->sets($service['parameters']) : [] as $set) {
                foreach (array_diff(self::ROLES, ['visitor']) as $role) {
                    yield [$name, $role, '/pluginproofservice.php', ['name' => $name, 'arguments' => json_encode((object) $set),
                        'sesskey' => $this->keys[$role]]];
                }
            }
        }
    }

    public function run(): void {
        $multi = curl_multi_init();
        $open = [];
        $again = [];
        $requests = $this->requests();
        do {
            while (count($open) < self::PARALLEL && $requests->valid()) {
                $request = $requests->current();
                $requests->next();
                $curl = $this->handle($request[1], $request[2], $request[3]);
                curl_multi_add_handle($multi, $curl);
                $open[spl_object_id($curl)] = [$curl, $request];
            }
            curl_multi_exec($multi, $running);
            curl_multi_select($multi, 0.2);
            while ($done = curl_multi_info_read($multi)) {
                [$curl, $request] = $open[spl_object_id($done['handle'])];
                unset($open[spl_object_id($done['handle'])]);
                if (self::isBroken($curl) && count($again) < self::REPEATED) {
                    $again[] = $request;
                } else {
                    $this->note($request, $curl);
                }
                curl_multi_remove_handle($multi, $curl);
            }
        } while ($open !== [] || $requests->valid());
        // A server with too much to do can fail once. A fault of the page comes back when it is asked alone.
        foreach ($again as $request) {
            $curl = $this->handle($request[1], $request[2], $request[3]);
            curl_multi_add_handle($multi, $curl);
            do {
                curl_multi_exec($multi, $running);
                curl_multi_select($multi, 0.2);
            } while ($running > 0);
            curl_multi_info_read($multi);
            $this->note($request, $curl);
            curl_multi_remove_handle($multi, $curl);
        }
    }

    private static function isBroken(CurlHandle $curl): bool {
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        return $status === 0 || $status >= 500;
    }

    /**
     * @param array{string, string, string, array<string, string>|null} $request
     */
    private function note(array $request, CurlHandle $curl): void {
        [$entry, $role, $path, $post] = $request;
        $body = (string) curl_multi_getcontent($curl);
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        $isRefused = $status !== 200 || str_contains($body, 'data-rel="fatalerror"') || str_contains($body, '"error":true')
            || str_contains($body, '"errorcode":');
        preg_match_all('/ppm\d{4}q/', $body, $found);
        $isHtml = str_contains((string) curl_getinfo($curl, CURLINFO_CONTENT_TYPE), 'text/html');
        $this->results[] = [
            'entry' => $entry,
            'role' => $role,
            'path' => $post === null ? $path : $post['arguments'],
            'status' => $status,
            'refused' => $isRefused,
            'reason' => $isRefused ? $this->reason($body, $status) : '',
            'markers' => array_values(array_unique($found[0])),
            'page' => $isHtml && $post === null,
            'live' => $isHtml && $found[0] !== [] ? $this->living($body) : [],
        ];
    }

    private function reason(string $body, int $status): string {
        $patterns = ['~<p class="errormessage">(.*?)</p>~s', '~class="alert alert-danger[^>]*>(.*?)</div>~s', '~"message":"([^"]*)"~',
            '~^Location: (.*)$~mi'];
        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $body, $match)) {
                $text = trim((string) preg_replace('/\s+/', ' ', strip_tags($match[1])));
                return "HTTP $status, " . mb_substr(str_replace($this->root, '', $text), 0, 140);
            }
        }
        return "HTTP $status";
    }

    /**
     * Markers that became elements of the page.
     *
     * @return string[]
     */
    private function living(string $body): array {
        $document = new DOMDocument();
        @$document->loadHTML(substr($body, (int) strpos($body, "\r\n\r\n") + 4), LIBXML_NONET);
        $result = [];
        foreach ((new DOMXPath($document))->query('//*[@data-pp and @onclick]') ?: [] as $element) {
            $result[] = $element instanceof DOMElement ? $element->getAttribute('data-pp') : '';
        }
        return array_values(array_unique($result));
    }
}

$read = static fn(string $name): array => json_decode((string) file_get_contents("/tmp/pluginproof/$name.json"), true);
$probe = new pluginproof_probe($read('plan'), $read('world'), $read('arguments'));
$probe->login();
$probe->run();
file_put_contents('/tmp/pluginproof/results.json', json_encode($probe->results, JSON_INVALID_UTF8_SUBSTITUTE));
