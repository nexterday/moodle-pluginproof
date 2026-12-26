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

namespace PluginProof\Template;

/**
 * Follows HTML text and knows whether the next character stands between tags, in an attribute, or in a script.
 */
final class HtmlContext
{
    public const ELEMENT = 'element';
    public const TAG = 'tag';
    public const ATTRIBUTE = 'attribute';
    public const SCRIPT = 'script';
    public const STYLE = 'style';
    public const COMMENT = 'comment';

    public string $state = self::ELEMENT;

    public string $tag = '';

    /** Name of the attribute whose value is being written. */
    public string $attribute = '';

    /** Text of the attribute value so far. */
    public string $before = '';

    private string $quote = '';

    private string $pending = '';

    public function __construct(string $state = self::ELEMENT)
    {
        $this->state = $state;
    }

    public function unquoted(): bool
    {
        return $this->state === self::ATTRIBUTE && $this->quote === '';
    }

    /**
     * Whether the text looks like HTML at all.
     */
    public static function isHtml(string $text): bool
    {
        return preg_match('~</?[a-zA-Z][^>]*~', $text) === 1;
    }

    /**
     * Something printed by a variable: it can be a name of an attribute or part of a value, but opens nothing.
     */
    public function value(): void
    {
        if ($this->state === self::TAG && $this->pending !== '' && str_ends_with($this->pending, '=')) {
            $this->startValue('');
        }
        if ($this->state === self::ATTRIBUTE) {
            $this->before .= '*';
        }
    }

    public function text(string $text): void
    {
        $length = strlen($text);
        for ($i = 0; $i < $length; $i++) {
            $char = $text[$i];
            switch ($this->state) {
                case self::ELEMENT:
                    $next = strpos($text, '<', $i);
                    if ($next === false) {
                        return;
                    }
                    $i = $next;
                    if (substr($text, $i, 4) === '<!--') {
                        $this->state = self::COMMENT;
                    } elseif (preg_match('~\G</?([a-zA-Z][\w:-]*)?~', $text, $match, 0, $i)) {
                        if (isset($match[1]) || strlen($match[0]) === 2 || $i === $length - 1) {
                            $this->state = self::TAG;
                            $this->tag = $match[0][1] ?? '' ? strtolower($match[1] ?? '') : '';
                            $this->tag = str_starts_with($match[0], '</') ? '/' . $this->tag : $this->tag;
                            $this->pending = '';
                            $i += strlen($match[0]) - 1;
                        }
                    }
                    break;
                case self::COMMENT:
                    $next = strpos($text, '-->', $i);
                    if ($next === false) {
                        return;
                    }
                    $i = $next + 2;
                    $this->state = self::ELEMENT;
                    break;
                case self::SCRIPT:
                case self::STYLE:
                    $next = stripos($text, '</' . $this->state, $i);
                    if ($next === false) {
                        return;
                    }
                    $i = $next - 1;
                    $this->state = self::ELEMENT;
                    break;
                case self::TAG:
                    if ($char === '>') {
                        $this->state = match ($this->tag) {
                            'script' => self::SCRIPT,
                            'style' => self::STYLE,
                            default => self::ELEMENT,
                        };
                    } elseif (($char === '"' || $char === "'") && str_ends_with($this->pending, '=')) {
                        $this->startValue($char);
                    } elseif (str_ends_with($this->pending, '=') && !ctype_space($char)) {
                        $this->startValue('');
                        $i--;
                    } elseif (ctype_space($char)) {
                        $this->pending = str_ends_with($this->pending, '=') ? $this->pending : $this->pending . ' ';
                    } else {
                        $this->pending .= $char;
                    }
                    break;
                case self::ATTRIBUTE:
                    if ($this->quote === '' ? (ctype_space($char) || $char === '>') : $char === $this->quote) {
                        $this->state = self::TAG;
                        $this->pending = '';
                        $this->attribute = '';
                        if ($char === '>') {
                            $i--;
                        }
                    } else {
                        $this->before .= $char;
                    }
                    break;
            }
        }
    }

    private function startValue(string $quote): void
    {
        $this->attribute = preg_match('/([^\s=]+)\s*=$/', $this->pending, $match) ? strtolower($match[1]) : '';
        $this->state = self::ATTRIBUTE;
        $this->quote = $quote;
        $this->before = '';
    }
}
