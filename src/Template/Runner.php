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

use PluginProof\Flow\Outputs;
use PluginProof\Flow\Value;
use PluginProof\Plugin\Plugin;

/**
 * Fills the templates of the plugin with values and checks each place where one is printed.
 */
final class Runner
{
    private const DEPTH = 10;

    /** @var array<string, Node[]|null> */
    private array $parsed = [];

    /** @var array<string, string> Templates that could not be read. */
    public array $errors = [];

    /** @var array<string, bool> */
    private array $done = [];

    /** @var array<string, bool> Templates that were filled at least once. */
    public array $used = [];

    /** @var array<string, Node[]> Content for blocks of a parent template. */
    private array $blocks = [];

    public function __construct(private readonly Plugin $plugin, private readonly Outputs $outputs)
    {
    }

    public function nextPass(): void
    {
        $this->done = [];
    }

    public function path(string $name): ?string
    {
        [$component, $template] = array_pad(explode('/', $name, 2), 2, '');
        if (!in_array($component, $this->plugin->functionPrefixes(), true)) {
            return null;
        }
        $path = "templates/$template.mustache";
        return $this->plugin->has($path) ? $path : null;
    }

    /**
     * @return Value HTML, or unknown for templates of other components.
     */
    public function run(string $name, Value $context): Value
    {
        // Moodle has pairs of templates for messages, one of them for plain text.
        $path = $this->path($name);
        if ($path === null) {
            return Value::unknown();
        }
        if (preg_match('/_(text|txt|plain|plaintext)$/', $name) && !preg_match('/<\w/', $this->plugin->read($path))) {
            return Value::safe();
        }
        $key = $name . '|' . $context->signature();
        if (!isset($this->done[$key])) {
            $this->done[$key] = true;
            $this->template($path, [$context], new HtmlContext(), 0);
        }
        return Value::safe();
    }

    /**
     * @param Value[] $stack
     */
    private function template(string $path, array $stack, HtmlContext $html, int $depth): void
    {
        if ($depth > self::DEPTH) {
            return;
        }
        $this->used[$path] = true;
        $this->nodes($this->parse($path), $stack, $html, $path, $depth);
    }

    /**
     * @return Node[]
     */
    private function parse(string $path): array
    {
        if (!array_key_exists($path, $this->parsed)) {
            try {
                $this->parsed[$path] = Parser::parse($this->plugin->read($path));
            } catch (SyntaxError $error) {
                $this->errors[$path] = $error->getMessage();
                $this->parsed[$path] = null;
            }
        }
        return $this->parsed[$path] ?? [];
    }

    /**
     * Reads all templates, so that errors are known for those that nothing fills.
     */
    public function parseAll(): void
    {
        foreach ($this->plugin->files('mustache') as $path) {
            if (str_starts_with($path, 'templates/')) {
                $this->parse($path);
            }
        }
    }

    /**
     * @param Node[] $nodes
     * @param Value[] $stack
     */
    private function nodes(array $nodes, array $stack, HtmlContext $html, string $path, int $depth): void
    {
        foreach ($nodes as $node) {
            switch ($node->type) {
                case Node::TEXT:
                    $html->text($node->text);
                    break;
                case Node::VARIABLE:
                case Node::UNESCAPED:
                    $value = $this->lookup($node->text, $stack);
                    if ($value !== null) {
                        $escape = $node->type === Node::VARIABLE;
                        $this->outputs->printed($value, $escape, $html, $node->text, $path, $node->line);
                    }
                    $html->value();
                    break;
                case Node::SECTION:
                    $this->section($node, $stack, $html, $path, $depth);
                    break;
                case Node::INVERTED:
                    $this->nodes($node->children, $stack, $html, $path, $depth);
                    break;
                case Node::PARTIAL:
                    $partial = $this->path($node->text);
                    if ($partial !== null) {
                        $this->template($partial, $stack, $html, $depth + 1);
                    }
                    break;
                case Node::PARENT:
                    $this->parent($node, $stack, $html, $path, $depth);
                    break;
                case Node::BLOCK:
                    $this->nodes($this->blocks[$node->text] ?? $node->children, $stack, $html, $path, $depth);
                    break;
            }
        }
    }

    /**
     * @param Value[] $stack
     */
    private function section(Node $node, array $stack, HtmlContext $html, string $path, int $depth): void
    {
        if ($node->text === 'js') {
            $this->nodes($node->children, $stack, new HtmlContext(HtmlContext::SCRIPT), $path, $depth);
            return;
        }
        if (in_array($node->text, ['str', 'cleanstr', 'pix', 'userdate', 'quote', 'shortentext'], true)) {
            $this->helper($node, $stack, $html, $path, $depth);
            return;
        }
        $value = $this->lookup($node->text, $stack);
        if ($value === null) {
            $this->nodes($node->children, $stack, $html, $path, $depth);
            return;
        }
        $isList = $value->items !== null || array_filter(array_keys($value->fields), 'is_int') !== [];
        if ($isList) {
            $value = Value::join($value->items, ...array_values($value->fields));
        }
        $this->nodes($node->children, [...$stack, $value], $html, $path, $depth);
    }

    /**
     * Variables given to a helper end up where the helper stands. Its other text is not HTML.
     *
     * @param Value[] $stack
     */
    private function helper(Node $node, array $stack, HtmlContext $html, string $path, int $depth): void
    {
        if ($node->text === 'quote' && $html->state === HtmlContext::SCRIPT) {
            // The helper writes a JSON text, which nothing can leave.
            return;
        }
        $isQuoted = $node->text === 'quote' && $html->state === HtmlContext::TAG;
        if ($isQuoted) {
            // The helper brings its own quotation marks: data-name={{#quote}}{{name}}{{/quote}}.
            $html->text('"');
        }
        foreach ($node->children as $child) {
            if ($child->type !== Node::TEXT) {
                $this->nodes([$child], $stack, $html, $path, $depth);
            }
        }
        $html->value();
        if ($isQuoted) {
            $html->text('"');
        }
    }

    /**
     * @param Value[] $stack
     */
    private function parent(Node $node, array $stack, HtmlContext $html, string $path, int $depth): void
    {
        $before = $this->blocks;
        foreach ($node->children as $child) {
            if ($child->type === Node::BLOCK) {
                $this->blocks[$child->text] ??= $child->children;
            }
        }
        $parent = $this->path($node->text);
        if ($parent !== null) {
            $this->template($parent, $stack, $html, $depth + 1);
        } else {
            foreach ($node->children as $child) {
                $this->nodes($child->children, $stack, new HtmlContext(), $path, $depth);
            }
        }
        $this->blocks = $before;
    }

    /**
     * @param Value[] $stack
     */
    private function lookup(string $name, array $stack): ?Value
    {
        if ($name === '.') {
            return $stack[count($stack) - 1] ?? null;
        }
        $parts = explode('.', $name);
        for ($level = count($stack) - 1; $level >= 0; $level--) {
            $value = $stack[$level]->fields[$parts[0]] ?? null;
            if ($value === null) {
                if ($stack[$level]->isUnknown() && $level === 0) {
                    return Value::unknown();
                }
                continue;
            }
            foreach (array_slice($parts, 1) as $part) {
                $value = $value?->fields[$part] ?? ($value?->isUnknown() ? Value::unknown() : null);
            }
            return $value;
        }
        return null;
    }
}
