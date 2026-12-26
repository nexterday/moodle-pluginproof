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
 * Reads the Mustache syntax that Moodle uses, including blocks.
 */
final class Parser
{
    /**
     * @return Node[]
     * @throws SyntaxError
     */
    public static function parse(string $source): array
    {
        $root = new Node(Node::SECTION, '', 1);
        $stack = [$root];
        $open = '{{';
        $close = '}}';
        $position = 0;
        $line = 1;
        $length = strlen($source);
        while ($position < $length) {
            $top = $stack[count($stack) - 1];
            $start = strpos($source, $open, $position);
            if ($start === false) {
                $top->children[] = new Node(Node::TEXT, substr($source, $position), $line);
                break;
            }
            if ($start > $position) {
                $text = substr($source, $position, $start - $position);
                $top->children[] = new Node(Node::TEXT, $text, $line);
                $line += substr_count($text, "\n");
            }
            $position = $start + strlen($open);
            $triple = $open === '{{' && ($source[$position] ?? '') === '{';
            $ending = $triple ? '}}}' : $close;
            $end = strpos($source, $ending, $position);
            if ($end === false) {
                throw new SyntaxError("Tag is not closed in line $line");
            }
            $tag = substr($source, $position, $end - $position);
            $position = $end + strlen($ending);
            $tagline = $line;
            $line += substr_count($tag, "\n");
            if ($triple) {
                $top->children[] = new Node(Node::UNESCAPED, trim(substr($tag, 1)), $tagline);
                continue;
            }
            $tag = trim($tag);
            $sign = $tag === '' ? '' : $tag[0];
            $name = trim(substr($tag, 1));
            switch ($sign) {
                case '!':
                    break;
                case '=':
                    $delimiters = preg_split('/\s+/', trim($tag, "= \t\r\n")) ?: [];
                    if (count($delimiters) !== 2) {
                        throw new SyntaxError("Wrong delimiters in line $tagline");
                    }
                    [$open, $close] = $delimiters;
                    break;
                case '&':
                    $top->children[] = new Node(Node::UNESCAPED, $name, $tagline);
                    break;
                case '>':
                    $top->children[] = new Node(Node::PARTIAL, $name, $tagline);
                    break;
                case '#':
                case '^':
                case '<':
                case '$':
                    $type = ['#' => Node::SECTION, '^' => Node::INVERTED, '<' => Node::PARENT, '$' => Node::BLOCK][$sign];
                    $node = new Node($type, $name, $tagline);
                    $top->children[] = $node;
                    $stack[] = $node;
                    break;
                case '/':
                    if (count($stack) < 2 || $top->text !== $name) {
                        throw new SyntaxError("Unexpected end of \"$name\" in line $tagline");
                    }
                    array_pop($stack);
                    break;
                default:
                    $top->children[] = new Node(Node::VARIABLE, $tag, $tagline);
            }
        }
        if (count($stack) > 1) {
            throw new SyntaxError('Section "' . $stack[count($stack) - 1]->text . '" is not closed');
        }
        return $root->children;
    }
}
