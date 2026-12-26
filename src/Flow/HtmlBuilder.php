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

use PluginProof\Template\HtmlContext;

/**
 * Joins texts and values to one text and notices values that stand in attributes.
 */
final class HtmlBuilder
{
    /**
     * @param array<int, string|Value> $parts Constant texts and values.
     */
    public static function join(array $parts, string $file, int $line): Value
    {
        $constant = '';
        foreach ($parts as $part) {
            $text = $part instanceof Value ? $part->constant() : $part;
            if ($text === null || ($part instanceof Value && $part->isUnknown())) {
                $constant = null;
                break;
            }
            $constant .= $text;
        }
        if ($constant !== null) {
            return Value::safe($constant);
        }
        $literal = implode('', array_filter($parts, 'is_string'));
        // "aria-label='" . s($name) . "'" is a piece of a tag that a template prints.
        $isPiece = is_string($parts[0] ?? null) && preg_match('/^\s*[a-z][a-z-]*=["\']/', $parts[0]) === 1;
        $isHtml = $isPiece || HtmlContext::isHtml($literal);
        $context = new HtmlContext($isPiece ? HtmlContext::TAG : HtmlContext::ELEMENT);
        $result = new Value();
        $start = $parts[0] ?? '';
        $start = $start instanceof Value ? (string) $start->constant() : $start;
        $anchored = preg_match('~^(https?://.|/|#|\?|mailto:)~i', $start) === 1;
        // $CFG->wwwroot . '/course/view.php?id=' . $id
        $second = $parts[1] ?? '';
        $anchored = $anchored || ($parts[0] ?? null) instanceof Value && $parts[0]->states === []
            && is_string($second) && str_starts_with($second, '/');
        foreach ($parts as $part) {
            if (is_string($part)) {
                $context->text($part);
                continue;
            }
            foreach ($part->flatStates() as $state => $origin) {
                $origin = $anchored ? $origin->anchored() : $origin;
                $attribute = $isHtml && in_array($context->state, [HtmlContext::ATTRIBUTE, HtmlContext::TAG], true);
                if ($attribute && in_array($state, Value::QUOTES, true)) {
                    $name = $context->attribute === '' ? 'a tag' : "the attribute $context->attribute";
                    $result->states[Value::RAW] ??= $origin->through("placed in $name without s()", $file, $line);
                } elseif ($isPiece && $attribute) {
                    continue;
                } elseif ($isHtml && in_array($state, Value::UNSAFE, true)) {
                    $result->states[Value::RAW] ??= $origin->through('placed in HTML', $file, $line);
                } elseif ($isHtml && $state !== Value::UNKNOWN) {
                    $clean = $state === Value::HTML || str_starts_with($state, Value::FULL);
                    $result->states[$clean ? Value::HTML : Value::FORMATTED] ??= $origin;
                } else {
                    $result->states[$state] ??= $origin;
                }
            }
            $context->value();
        }
        return $result;
    }
}
