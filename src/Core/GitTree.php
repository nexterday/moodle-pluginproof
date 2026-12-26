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

namespace PluginProof\Core;

/**
 * Reads the committed files of a git checkout as one stream, without opening each file.
 */
final class GitTree
{
    /**
     * @param callable(string): bool $wanted Whether the content of a path is needed.
     * @return \Generator<string, string> Content by path.
     */
    public static function files(string $directory, callable $wanted): \Generator
    {
        $process = proc_open(['git', '-C', $directory, 'archive', '--format=tar', 'HEAD'], [1 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) {
            throw new \InvalidArgumentException('The program git could not be started');
        }
        $long = '';
        while (strlen($header = self::read($pipes[1], 512)) === 512 && trim($header, "\0") !== '') {
            $size = (int) octdec(trim(substr($header, 124, 12), " \0"));
            $kind = $header[156];
            $content = $size === 0 ? '' : self::read($pipes[1], $size);
            if ($size % 512 !== 0) {
                self::read($pipes[1], 512 - $size % 512);
            }
            if ($kind === 'x') {
                $long = preg_match('/\d+ path=(.*)\n/', $content, $match) ? $match[1] : '';
                continue;
            }
            $prefix = rtrim(substr($header, 345, 155), "\0");
            $path = $long !== '' ? $long : ($prefix === '' ? '' : "$prefix/") . rtrim(substr($header, 0, 100), "\0");
            $long = $kind === 'g' ? $long : '';
            if ($kind === '0' && $wanted($path)) {
                yield $path => $content;
            }
        }
        // The rest is padding. Git must be able to write it, otherwise it ends with an error.
        stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        if (proc_close($process) > 0) {
            throw new \InvalidArgumentException("There is no git checkout in $directory");
        }
    }

    /**
     * @param resource $stream
     */
    private static function read(mixed $stream, int $length): string
    {
        $data = '';
        while (strlen($data) < $length && !feof($stream)) {
            $data .= (string) fread($stream, max(1, $length - strlen($data)));
        }
        return $data;
    }
}
