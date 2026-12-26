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
 * Opens the pages again in a browser, because scripts can turn harmless text into markup.
 */

/**
 * Talks to the browser with the WebDriver protocol.
 */
class pluginproof_browser {
    private const MAX_PAGES = 90;

    /** The scripts of Moodle have finished, at the latest after this number of seconds. */
    private const PATIENCE = 6;

    private const ROLES = ['student', 'teacher', 'admin'];

    private string $server;

    /** @var array<int, array<string, mixed>> */
    public array $results = [];

    /** @var string[] */
    public array $notes = [];

    public int $visits = 0;

    public function __construct() {
        $this->server = 'http://' . getenv('PLUGINPROOF_RUN') . '-browser:4444';
        $options = ['args' => ['--headless=new', '--no-sandbox', '--disable-gpu']];
        $always = ['browserName' => 'chrome', 'goog:chromeOptions' => $options, 'unhandledPromptBehavior' => 'dismiss',
            'timeouts' => ['pageLoad' => 20000, 'script' => 10000]];
        $session = $this->send('POST', '/session', ['capabilities' => ['alwaysMatch' => $always]]);
        $this->server .= '/session/' . $session['sessionId'];
    }

    /**
     * @param array<string, mixed>|null $data
     */
    private function send(string $method, string $path, ?array $data = null): mixed {
        $curl = curl_init($this->server . $path);
        curl_setopt_array($curl, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 60,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json']]);
        if ($data !== null) {
            curl_setopt($curl, CURLOPT_POSTFIELDS, json_encode($data === [] ? new stdClass() : $data));
        }
        $answer = json_decode((string) curl_exec($curl), true);
        $value = $answer['value'] ?? null;
        if (curl_getinfo($curl, CURLINFO_RESPONSE_CODE) !== 200) {
            throw new RuntimeException((string) ($value['message'] ?? 'no answer from the browser'));
        }
        return $value;
    }

    private function script(string $code): mixed {
        return $this->send('POST', '/execute/sync', ['script' => $code, 'args' => []]);
    }

    /**
     * Pages that opened before, each once for each person.
     *
     * @param array<int, array<string, mixed>> $results
     * @return array<string, array<int, array{string, string}>> Entry and path by role.
     */
    private function pages(array $results): array {
        $found = [];
        foreach ($results as $result) {
            if ($result['page'] && !$result['refused'] && in_array($result['role'], self::ROLES, true)) {
                // An address that shows marked text is worth more than the first one.
                $key = "$result[role] $result[entry]";
                if (!isset($found[$key]) || ($found[$key]['markers'] === [] && $result['markers'] !== [])) {
                    $found[$key] = $result;
                }
            }
        }
        if (count($found) > self::MAX_PAGES) {
            $this->notes[] = 'The browser opened ' . self::MAX_PAGES . ' of ' . count($found) . ' pages';
        }
        $pages = [];
        foreach (array_slice($found, 0, self::MAX_PAGES) as $result) {
            $pages[$result['role']][] = [$result['entry'], $result['path']];
        }
        return $pages;
    }

    /**
     * @param array<int, array<string, mixed>> $results
     */
    public function run(array $results): void {
        $root = 'http://' . getenv('PLUGINPROOF_HOST');
        foreach ($this->pages($results) as $role => $pages) {
            // A cookie can only be set for the address that is open.
            $this->send('POST', '/url', ['url' => "$root/robots.txt"]);
            $this->send('DELETE', '/cookie');
            foreach (file("/tmp/pluginproof/$role.jar") ?: [] as $line) {
                $parts = explode("\t", trim($line));
                if (count($parts) === 7) {
                    $this->send('POST', '/cookie', ['cookie' => ['name' => $parts[5], 'value' => $parts[6], 'path' => '/']]);
                }
            }
            foreach ($pages as [$entry, $path]) {
                try {
                    $this->visit($root, $entry, $role, $path);
                } catch (RuntimeException $error) {
                    $this->notes[] = "The browser could not show $path: " . strtok($error->getMessage(), "\n");
                }
            }
        }
        $this->send('DELETE', '');
    }

    private function visit(string $root, string $entry, string $role, string $path): void {
        $this->send('POST', '/url', ['url' => $root . $path]);
        $this->visits++;
        $isQuiet = 'return document.readyState === "complete" && !(window.M && M.util && M.util.pending_js && M.util.pending_js.length)';
        $end = microtime(true) + self::PATIENCE;
        // Twice in a row, because one script can start the next.
        for ($quiet = 0; $quiet < 2 && microtime(true) < $end; usleep(150_000)) {
            $quiet = $this->script($isQuiet) === true ? $quiet + 1 : 0;
        }
        [$markers, $live] = $this->script('const all = document.documentElement.outerHTML.match(/ppm\d{4}q/g) || [];'
            . 'const live = [...document.querySelectorAll("[data-pp][onclick]")].map((e) => e.getAttribute("data-pp"));'
            . 'return [[...new Set(all)], [...new Set(live)]];');
        $this->results[] = ['entry' => $entry, 'role' => $role, 'path' => "$path (browser)", 'refused' => false, 'reason' => '',
            'markers' => $markers, 'live' => $live];
    }
}

$browser = new pluginproof_browser();
$browser->run(json_decode((string) file_get_contents('/tmp/pluginproof/results.json'), true));
file_put_contents('/tmp/pluginproof/browser.json', json_encode(
    ['results' => $browser->results, 'notes' => $browser->notes, 'visits' => $browser->visits],
    JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE
));
