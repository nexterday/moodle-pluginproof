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

namespace PluginProof\Flow;

use PluginProof\Code\Call;

/**
 * What functions of PHP and Moodle do with the text they get.
 */
final class Functions
{
    private const HARMLESS = ['count', 'sizeof', 'strlen', 'time', 'intval', 'floatval', 'boolval', 'round', 'floor', 'ceil',
        'abs', 'max', 'min', 'userdate', 'usergetdate', 'usertime', 'format_time', 'format_float', 'number_format',
        'md5', 'sha1', 'hash', 'crc32', 'uniqid', 'random_int', 'random_string', 'bin2hex', 'sesskey', 'is_array',
        'in_array', 'array_search', 'isset', 'empty', 'is_numeric', 'is_string', 'is_object', 'has_capability',
        'has_any_capability', 'is_enrolled', 'isloggedin', 'isguestuser', 'is_siteadmin', 'urlencode', 'rawurlencode',
        'base64_encode', 'display_size', 'get_string_manager', 'strpos', 'stripos', 'strcmp', 'strcasecmp', 'preg_match',
        'preg_match_all', 'array_sum', 'array_product', 'date', 'gmdate', 'strtotime', 'mktime', 'microtime',
        'http_build_query', 'property_exists', 'method_exists', 'class_exists', 'function_exists', 'get_class',
        'gettype', 'spl_object_id', 'current_language', 'get_config', 'debugging', 'mtrace', 'ord', 'dechex',
        'clean_filename', 'grade_format_gradevalue', 'format_weight', 'array_key_exists', 'str_contains',
        'str_starts_with', 'str_ends_with', 'ctype_digit', 'is_int', 'is_null', 'usort', 'uasort', 'uksort', 'ksort',
        'sort', 'asort', 'rsort', 'arsort', 'krsort', 'shuffle', 'rand', 'mt_rand', 'random_bytes', 'image_url',
        'print_error', 'phpversion', 'php_sapi_name', 'session_id', 'getremoteaddr', 'range',
        'get_user_preferences', 'groups_get_activity_groupmode', 'filesize', 'filemtime', 'levenshtein', 'similar_text'];

    /** The result holds the text of the first argument, or of its parts. */
    private const FIRST = ['trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper', 'ucfirst', 'lcfirst', 'ucwords', 'nl2br',
        'substr', 'mb_substr', 'mb_strtolower', 'mb_strtoupper', 'mb_strimwidth', 'wordwrap', 'str_pad', 'strrev',
        'array_values', 'array_filter', 'array_unique', 'array_reverse', 'array_slice', 'array_chunk', 'array_shift',
        'array_pop', 'reset', 'end', 'current', 'next', 'stripslashes', 'addslashes', 'array_flip', 'array_keys',
        'fullclone', 'iterator_to_array', 'str_split', 'mb_str_split', 'array_column', 'str_repeat',
        'stripslashes_recursive',
        'array_rand', 'strstr', 'strrchr', 'chunk_split', 'str_word_count', 'array_change_key_case'];

    /** Return HTML that is ready for the page. */
    private const CLEANED = ['format_text', 'clean_text', 'purify_html', 'format_module_intro', 'format_text_email'];

    /**
     * @param Value[] $arguments
     * @return Value|null Null when the function is not known.
     */
    public static function apply(Call $call, array $arguments, string $file): ?Value
    {
        $name = $call->name;
        $line = $call->line();
        $first = $arguments[0] ?? Value::safe();
        if (in_array($name, self::HARMLESS, true)) {
            return Value::safe();
        }
        if (in_array($name, ['s', 'clean_string'], true)) {
            return $first->escaped();
        }
        if (in_array($name, ['htmlspecialchars', 'htmlentities'], true)) {
            return $first->text(static fn(string $s): string => Value::escape($s, Value::FULL));
        }
        if (in_array($name, self::CLEANED, true)) {
            return self::toHtml($first, $name . '()', $file, $line);
        }
        if ($name === 'format_string') {
            return self::formatString($arguments, $file, $line);
        }
        if (in_array($name, self::FIRST, true)) {
            return self::part($name, $arguments);
        }
        return match ($name) {
            'strip_tags' => $first->text(static fn(string $s): string => $s === Value::RAW || $s === Value::HTML
                ? Value::PLAIN : $s),
            'htmlspecialchars_decode', 'html_entity_decode' => $first->text(
                static fn(string $s): string => Value::levels($s) === 0 && $s !== Value::UNKNOWN
                    ? Value::RAW : Value::decode($s),
                'entities decoded',
                $file,
                $line
            ),
            'html_to_text', 'content_to_text' => $first->text(
                static fn(string $s): string => $s === Value::UNKNOWN ? $s : Value::RAW,
                "$name()",
                $file,
                $line
            ),
            'implode', 'join' => self::merge(...$arguments),
            'sprintf', 'vsprintf', 'str_replace', 'str_ireplace', 'preg_replace', 'strtr', 'substr_replace',
            'preg_quote' => self::replaced($name, $arguments, $file, $line),
            'explode', 'preg_split', 'mb_split' => self::listOf($arguments[1] ?? Value::safe()),
            'array_merge', 'array_replace', 'array_merge_recursive', 'array_combine', 'array_diff', 'array_intersect',
            'array_diff_key', 'array_intersect_key' => self::mergeArrays($name, $arguments),
            'array_fill_keys', 'array_fill' => self::listOf($arguments[count($arguments) - 1] ?? Value::safe()),
            'array_pad' => Value::join($first, self::listOf($arguments[2] ?? Value::safe())),
            'json_encode' => self::json($first),
            'json_decode' => $first->json ?? self::decoded($first),
            'shorten_text' => $first->text(static fn(string $s): string => $s),
            'fullname' => self::fullName($call, $first, $file, $line),
            'markdown_to_html', 'text_to_html' => $first->text(static fn(string $s): string => $s),
            'get_string' => self::merge($arguments[2] ?? Value::safe()),
            'clean_param' => self::cleaned($first, $arguments[1] ?? Value::safe()),
            'file_get_contents' => Value::unknown(),
            default => null,
        };
    }

    private static function toHtml(Value $value, string $step, string $file, int $line): Value
    {
        return $value->text(
            static fn(string $s): string => $s === Value::UNKNOWN ? $s : Value::HTML,
            $step,
            $file,
            $line
        );
    }

    /**
     * @param Value[] $arguments
     */
    private static function formatString(array $arguments, string $file, int $line): Value
    {
        $escape = $arguments[2]->fields['escape'] ?? $arguments[4] ?? null;
        $off = $escape !== null && $escape->constants === ['false'];
        return $arguments[0]->text(static function (string $state) use ($off): string {
            if (!in_array($state, [Value::RAW, Value::PLAIN], true)) {
                return $state;
            }
            return $off ? Value::PLAIN : Value::FORMATTED;
        }, $off ? "format_string() with 'escape' => false" : 'format_string()', $file, $line);
    }

    /**
     * @param Value[] $arguments
     */
    private static function part(string $name, array $arguments): Value
    {
        $first = $arguments[0] ?? Value::safe();
        if ($name === 'array_column') {
            $key = ($arguments[1] ?? Value::safe())->constant();
            $element = Value::join($first->items, ...array_values($first->fields));
            return $key === null ? Value::unknown() : self::listOf($element->fields[$key] ?? Value::unknown());
        }
        if (in_array($name, ['array_shift', 'array_pop', 'reset', 'end', 'current', 'next'], true)) {
            return $first->isStructure() ? Value::join($first->items, ...array_values($first->fields)) : $first;
        }
        if ($name === 'array_keys') {
            return $first->states === [] ? Value::safe() : $first;
        }
        if ($first->constant() !== null) {
            return Value::safe();
        }
        return $first;
    }

    public static function merge(Value ...$values): Value
    {
        $result = new Value();
        foreach ($values as $value) {
            $result->states += $value->flatStates();
        }
        return $result;
    }

    public static function listOf(Value $element): Value
    {
        $result = new Value();
        $element = clone $element;
        $element->constants = [];
        $result->items = $element;
        return $result;
    }

    /**
     * @param Value[] $arguments
     */
    private static function replaced(string $name, array $arguments, string $file, int $line): Value
    {
        $replace = in_array($name, ['str_replace', 'str_ireplace', 'preg_replace'], true);
        $subject = $replace ? ($arguments[2] ?? Value::safe()) : ($arguments[0] ?? Value::safe());
        if ($name === 'sprintf' && $subject->constant() !== null) {
            $texts = preg_split('/%(?:\d+\$)?[-+0 ]*\d*(?:\.\d+)?[sdfFuxXeEgGc]/', (string) $subject->constant()) ?: [];
            $parts = [];
            foreach ($texts as $number => $text) {
                $parts[] = $text;
                if ($number < count($texts) - 1) {
                    $parts[] = $arguments[$number + 1] ?? Value::safe();
                }
            }
            return HtmlBuilder::join($parts, $file, $line);
        }
        if ($name === 'preg_replace' && $subject->states !== []) {
            // Everything except a list of harmless characters is removed.
            $pattern = (string) ($arguments[0]->constant() ?? '');
            if (preg_match('/^(.)\[\^([^\]]+)\]\+?\1[a-z]*$/i', $pattern, $match) && !preg_match('/["\'<>&]/', $match[2])) {
                return Value::safe();
            }
        }
        return self::merge($subject, ...($replace ? [$arguments[1] ?? Value::safe()] : array_slice($arguments, 1)));
    }

    /**
     * @param Value[] $arguments
     */
    private static function mergeArrays(string $name, array $arguments): Value
    {
        if (str_starts_with($name, 'array_diff') || str_starts_with($name, 'array_intersect')) {
            return $arguments[0] ?? Value::safe();
        }
        if ($name === 'array_combine') {
            return $arguments[1] ?? Value::safe();
        }
        $result = new Value();
        $items = [];
        foreach ($arguments as $argument) {
            $result->states += $argument->states;
            foreach ($argument->fields as $key => $field) {
                if (is_int($key)) {
                    $items[] = $field;
                } else {
                    $result->fields[$key] = $field;
                }
            }
            $items[] = $argument->items;
        }
        $items = array_filter($items);
        $result->items = $items === [] ? null : Value::join(...$items);
        return $result;
    }

    private static function json(Value $value): Value
    {
        $result = new Value();
        $result->json = $value;
        return $result;
    }

    private static function decoded(Value $value): Value
    {
        if ($value->states === []) {
            return Value::safe();
        }
        $result = new Value();
        // What the parts of a stored text went through before is not known.
        $result->states = array_map(
            static fn(Origin $o): Origin => $o->category === Origin::RECORD ? $o->doubtful() : $o,
            $value->states
        );
        return $result;
    }

    private static function fullName(Call $call, Value $person, string $file, int $line): Value
    {
        $origin = new Origin(Origin::PERSON, 'The name of a user', $file, $line);
        return Value::of(Value::RAW, $origin);
    }

    private static function cleaned(Value $value, Value $type): Value
    {
        $origin = $value->flatStates()[Value::RAW] ?? null;
        $clean = Params::clean($type->constant(), $origin ?? new Origin(Origin::CORE, 'A cleaned value', '', 0, false));
        if ($clean->states === [] || ($origin !== null && !$clean->isUnknown())) {
            return $clean;
        }
        return $value->text(static fn(string $s): string => $s);
    }
}
