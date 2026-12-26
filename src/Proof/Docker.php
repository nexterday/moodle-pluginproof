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

/**
 * Starts programs in containers.
 */
class Docker
{
    /**
     * @param list<string> $arguments
     * @param string|null $input File that is handed over as standard input.
     * @param string|null $output File for the result instead of the return value.
     */
    public function run(array $arguments, ?string $input = null, ?string $output = null, int $limit = 600): string
    {
        [$code, $text] = $this->attempt($arguments, $input, $output, $limit);
        if ($code !== 0) {
            $command = implode(' ', array_slice($arguments, 0, 3));
            throw new \RuntimeException("docker $command failed: " . trim(substr($text, -1500)));
        }
        return $text;
    }

    /**
     * @param list<string> $arguments
     * @return array{int, string} Exit code and the text of both outputs.
     */
    public function attempt(array $arguments, ?string $input = null, ?string $output = null, int $limit = 600): array
    {
        $errors = tmpfile();
        $result = $output === null ? tmpfile() : fopen($output, 'w');
        if ($errors === false || $result === false) {
            throw new \RuntimeException('No temporary file could be made');
        }
        $process = proc_open(
            ['docker', ...$arguments],
            [['file', $input ?? '/dev/null', 'r'], $result, $errors],
            $pipes
        );
        if (!is_resource($process)) {
            throw new \RuntimeException('The program docker could not be started');
        }
        $end = microtime(true) + $limit;
        while (($status = proc_get_status($process))['running']) {
            if (microtime(true) > $end) {
                proc_terminate($process);
                throw new \RuntimeException('docker ' . $arguments[0] . " took longer than $limit seconds");
            }
            usleep(50_000);
        }
        proc_close($process);
        rewind($errors);
        $text = $output === null ? (rewind($result) ? (string) stream_get_contents($result) : '') : '';
        // Messages go to the end, because the result of a program is read from the beginning.
        return [$status['exitcode'], $text . stream_get_contents($errors)];
    }
}
