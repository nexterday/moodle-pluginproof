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

use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\ParserFactory;

/**
 * Reads the source of one Moodle version and stores what the rules need to know about it.
 */
final class Builder
{
    private const SKIPPED = '~(^|/)(tests|vendor|markbaker|node_modules|lang|yui|amd|fixtures|\.github|\.upgradenotes)/~';

    /** A function, a class or a method. */
    private const SYMBOL = '\\\\?[\w\\\\]+(?:(?:::|->)\w+)?(?:\(\))?';

    private const FUNCTION = '/^\s*function\s+&?\s*(\w+)\s*\(/';
    private const CLASS_LIKE = '/^\s*(?:(?:abstract|final|readonly)\s+)*(?:class|interface|trait|enum)\s+(\w+)/';
    private const METHOD = '/^\s*(?:(?:public|protected|private|static|abstract|final)\s+)+function\s+&?\s*(\w+)\s*\(/';

    /** @var array<string, true> */
    private array $functions = [];

    /** @var array<string, true> */
    private array $classes = [];

    /** @var array<string, array{since: string, replacement: string}> */
    private array $deprecated = [];

    /** @var array<string, array<string, string>> Variables of the core templates: "raw", "escaped" or "both". */
    private array $templates = [];

    /** @var array<string, true> */
    private array $capabilities = [];

    /** @var array<string, array{parent: string, methods: array<string, string[]>}> */
    private array $renderers = [];

    /** @var array<string, string> Old and new names of classes. */
    private array $renamed = [];

    /**
     * @param string $source Git checkout of Moodle. Files that are not committed are ignored.
     * @param string $data Directory for the results, one directory for each version is made in it.
     * @return string The version, such as 5.3.
     */
    public function build(string $source, string $data): string
    {
        $about = '';
        $foreign = [];
        $lists = static fn(string $path): bool => str_ends_with($path, 'thirdpartylibs.xml');
        foreach (GitTree::files($source, $lists) as $path => $content) {
            preg_match_all('~<location>\s*([^<]+?)/?\s*</location>~', $content, $match);
            foreach ($match[1] as $location) {
                $foreign[] = preg_quote(ltrim(dirname($path) . '/' . $location, './'), '~');
            }
        }
        $foreign = '~^(' . implode('|', $foreign) . ')(/|$)~';
        $wanted = static fn(string $path): bool => preg_match('/\.(php|mustache)$/', $path) === 1
            && !preg_match(self::SKIPPED, $path) && !preg_match($foreign, $path);
        foreach (GitTree::files($source, $wanted) as $path => $content) {
            $path = (string) preg_replace('~^public/~', '', $path);
            if ($path === 'version.php') {
                $about = $content;
            } elseif (str_ends_with($path, '.php')) {
                $this->php($path, $content);
                if (str_ends_with($path, 'renderer.php')) {
                    $this->renderers += $this->renderers($content);
                }
            } else {
                $this->template($path, $content);
            }
        }
        if (
            !preg_match('/\$release\s*=\s*[\'"]((\d+\.\d+)[^\'"]*)/', $about, $release)
            || !preg_match('/\$branch\s*=\s*[\'"](\d+)/', $about, $branch)
            || !preg_match('/\$version\s*=\s*([\d.]+)/', $about, $version)
        ) {
            throw new \InvalidArgumentException("There is no Moodle in $source");
        }
        $directory = "$data/$release[2]";
        if (!is_dir($directory) && !mkdir($directory, 0755, true)) {
            throw new \InvalidArgumentException("The directory $directory cannot be made");
        }
        ksort($this->deprecated);
        ksort($this->templates);
        ksort($this->renamed);
        ksort($this->renderers);
        $about = ['release' => $release[1], 'branch' => (int) $branch[1], 'version' => $version[1]];
        $this->json("$directory/about.json", $about);
        $this->json("$directory/deprecated.json", $this->deprecated);
        $this->json("$directory/renamed.json", $this->renamed);
        $this->json("$directory/templates.json", $this->templates);
        $this->lines("$directory/renderers.json", $this->renderers);
        $this->names("$directory/functions.txt", $this->functions);
        $this->names("$directory/classes.txt", $this->classes);
        $this->names("$directory/capabilities.txt", $this->capabilities);
        return $release[2];
    }

    /**
     * @param array<string, mixed> $content
     */
    private function json(string $path, array $content): void
    {
        $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR;
        file_put_contents($path, json_encode($content, $flags) . "\n");
    }

    /**
     * One line for each entry, so that a new version changes few lines.
     *
     * @param array<string, mixed> $content
     */
    private function lines(string $path, array $content): void
    {
        $lines = [];
        foreach ($content as $name => $value) {
            $flags = JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR;
            $lines[] = json_encode($name, $flags) . ': ' . json_encode($value, $flags);
        }
        file_put_contents($path, "{\n" . implode(",\n", $lines) . "\n}\n");
    }

    /**
     * @return array<string, array{parent: string, methods: array<string, string[]>}>
     */
    private function renderers(string $code): array
    {
        $statements = (new ParserFactory())->createForNewestSupportedVersion()->parse($code) ?? [];
        $names = new NodeTraverser(new NameResolver());
        return Renderers::in($names->traverse($statements));
    }

    /**
     * @param array<string, true> $names
     */
    private function names(string $path, array $names): void
    {
        $names = array_keys($names);
        sort($names);
        file_put_contents($path, implode("\n", $names) . "\n");
    }

    private function php(string $path, string $code): void
    {
        if (str_ends_with($path, 'db/access.php')) {
            preg_match_all('~^\s*[\'"](\w+/\w+:\w+)[\'"]\s*=>~m', $code, $match);
            $this->capabilities += array_fill_keys($match[1], true);
        }
        if (str_ends_with($path, 'db/renamedclasses.php')) {
            $name = '[\'"\\\\]*([\w\\\\]+?)(?:::class|[\'"])';
            preg_match_all("~^\\s*$name\\s*=>\\s*$name~m", $code, $match);
            foreach ($match[1] as $index => $old) {
                $old = strtolower(str_replace('\\\\', '\\', $old));
                $this->renamed[$old] = str_replace('\\\\', '\\', $match[2][$index]);
                $this->classes[$old] = true;
            }
            return;
        }
        if (str_ends_with($path, 'db/legacyclasses.php')) {
            preg_match_all('~^\s*[\'"\\\\]*([\w\\\\]+?)(?:::class|[\'"])\s*=>~m', $code, $match);
            foreach ($match[1] as $name) {
                $this->classes[strtolower(str_replace('\\\\', '\\', $name))] = true;
            }
            return;
        }
        // Old names of moved classes.
        $alias = '~class_alias\([^;]*?,\s*[\'"\\\\]*([\w\\\\]+?)(?:::class|[\'"])\s*,?\s*(?:\w+\s*)?\)~';
        preg_match_all($alias, $code, $match);
        foreach ($match[1] as $name) {
            $this->classes[strtolower(str_replace('\\\\', '\\', $name))] = true;
        }
        $namespace = '';
        $class = '';
        $note = null;
        $comment = '';
        $isComment = false;
        $lines = explode("\n", $code);
        foreach ($lines as $number => $line) {
            $trimmed = ltrim($line);
            if ($isComment || str_starts_with($trimmed, '/**')) {
                $comment = str_starts_with($trimmed, '/**') ? $line : $comment . "\n" . $line;
                $isComment = !str_contains($line, '*/');
                if (!$isComment) {
                    $note = self::fromComment($comment);
                }
                continue;
            }
            if (str_starts_with($trimmed, '#[')) {
                if (preg_match('/#\[\\\\?(core\\\\attribute\\\\)?deprecated/', $trimmed)) {
                    $note = self::fromAttribute(implode(' ', array_slice($lines, $number, 10)));
                }
                continue;
            }
            if (preg_match('/^namespace\s+([\w\\\\]+)/', $line, $match)) {
                $namespace = $match[1] . '\\';
            } elseif (preg_match(self::CLASS_LIKE, $line, $match)) {
                $class = strtolower($namespace . $match[1]);
                $this->classes[$class] = true;
                $this->mark("class $class", $note);
                $note = null;
            } elseif (preg_match(self::METHOD, $line, $match)) {
                $this->mark("method $class::" . strtolower($match[1]), $note);
                $note = null;
            } elseif (preg_match(self::FUNCTION, $line, $match)) {
                if ($class === '' || !str_starts_with($line, ' ')) {
                    $name = strtolower($namespace . $match[1]);
                    $this->functions[$name] = true;
                    $this->mark("function $name", $note);
                }
                $note = null;
            } elseif ($trimmed !== '' && !preg_match('/^(\)|\'|"|[a-z]+:|\*)/', $trimmed)) {
                $note = null;
            }
        }
    }

    /**
     * @param array{since: string, replacement: string}|null $note
     */
    private function mark(string $name, ?array $note): void
    {
        if ($note !== null) {
            $this->deprecated[$name] = $note;
        }
    }

    /**
     * @return array{since: string, replacement: string}|null
     */
    private static function fromComment(string $comment): ?array
    {
        if (!preg_match('/@deprecated\b(.*)/s', $comment, $match)) {
            return null;
        }
        $text = preg_split('/\n\s*\* @/', $match[1])[0] ?? '';
        $text = trim((string) preg_replace('/\s*\n\s*\*\s?/', ' ', $text), " */\n");
        preg_match('/(\d+\.\d+)/', $text, $since);
        $before = '(?:use|by|with|see|favou?r of)\s+(?:the\s+)?\{?@?(?:see\s+|link\s+)?';
        preg_match("/$before(" . self::SYMBOL . ')/i', $text, $use);
        $use = $use[1] ?? '';
        return ['since' => $since[1] ?? '', 'replacement' => preg_match('/[_\\\\:>(]/', $use) ? $use : ''];
    }

    /**
     * @return array{since: string, replacement: string}
     */
    private static function fromAttribute(string $text): array
    {
        $text = explode(')]', $text)[0];
        preg_match('/since:\s*[\'"]([\d.]+)/', $text, $since);
        $before = '(?:replacement:|deprecated\()\s*(?:replacement:\s*)?[\'"]?';
        preg_match("/$before(" . self::SYMBOL . ')/', $text, $use);
        $use = preg_replace('/::class$/', '', $use[1] ?? '') ?? '';
        $use = in_array(rtrim($use, ':'), ['since', 'reason', 'mdl', 'final', 'null', 'replacement'], true) ? '' : $use;
        return ['since' => $since[1] ?? '', 'replacement' => str_replace('\\\\', '\\', $use)];
    }

    private function template(string $path, string $code): void
    {
        if (!preg_match('~^(?:lib|(.+?))/templates/(.+)\.mustache$~', $path, $match)) {
            return;
        }
        $component = $match[1] === '' ? 'core' : Components::name($match[1]);
        $code = (string) preg_replace('/\{\{!.*?\}\}/s', '', $code);
        $code = (string) preg_replace('/\{\{!.*/s', '', $code);
        $variables = [];
        preg_match_all('/\{\{\{\s*([\w.]+)\s*\}\}\}|\{\{&\s*([\w.]+)\s*\}\}/', $code, $raw);
        foreach (array_filter([...$raw[1], ...$raw[2]]) as $name) {
            $variables[$name] = 'raw';
        }
        preg_match_all('/(?<!\{)\{\{\s*([\w.]+)\s*\}\}(?!\})/', $code, $escaped);
        foreach ($escaped[1] as $name) {
            $variables[$name] = ($variables[$name] ?? 'escaped') === 'escaped' ? 'escaped' : 'both';
        }
        ksort($variables);
        $this->templates["$component/$match[2]"] = $variables;
    }
}
