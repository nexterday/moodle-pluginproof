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

namespace PluginProof\Plugin;

/**
 * One entry of thirdpartylibs.xml.
 */
final class Library
{
    public function __construct(
        public readonly string $location,
        public readonly string $name,
        public readonly string $version,
    ) {
    }

    /**
     * @return self[]
     */
    public static function fromFile(string $path): array
    {
        if (!is_file($path) || is_link($path)) {
            return [];
        }
        $before = libxml_use_internal_errors(true);
        $xml = simplexml_load_file($path, \SimpleXMLElement::class, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($before);
        if ($xml === false) {
            return [];
        }
        $libraries = [];
        foreach ($xml->library as $library) {
            $location = trim((string) $library->location, " \t\n\r/");
            if ($location !== '' && $location !== '.' && !str_contains($location, '..')) {
                $libraries[] = new self($location, trim((string) $library->name), trim((string) $library->version));
            }
        }
        return $libraries;
    }
}
