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

namespace PluginProof\Rule;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PluginProof\Analysis;
use PluginProof\Code\Call;
use PluginProof\Code\Unit;
use PluginProof\Finding\Finding;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

/**
 * Rules that somebody wrote in a YAML file.
 */
final class OwnRules
{
    private const FIELDS = ['id', 'title', 'severity', 'call', 'argument', 'contains', 'unless', 'in', 'advice'];

    /**
     * @param list<array<string, mixed>> $rules
     */
    private function __construct(private readonly array $rules)
    {
    }

    public static function none(): self
    {
        return new self([]);
    }

    public static function load(string $path): self
    {
        try {
            $data = Yaml::parse((string) file_get_contents($path));
        } catch (ParseException $error) {
            throw new \InvalidArgumentException("$path: " . $error->getMessage());
        }
        $rules = is_array($data) && is_array($data['rules'] ?? null) ? array_values($data['rules']) : null;
        if ($rules === null) {
            throw new \InvalidArgumentException("$path: the list \"rules\" is missing");
        }
        foreach ($rules as $number => $rule) {
            $where = "$path, rule " . ($number + 1);
            if (!is_array($rule)) {
                throw new \InvalidArgumentException("$where: not a list of fields");
            }
            $unknown = array_diff(array_keys($rule), self::FIELDS);
            if ($unknown !== []) {
                throw new \InvalidArgumentException("$where: unknown field " . implode(', ', $unknown));
            }
            foreach (['id', 'title', 'call'] as $field) {
                if (!is_string($rule[$field] ?? null) || trim($rule[$field]) === '') {
                    throw new \InvalidArgumentException("$where: the field $field is missing");
                }
            }
            if (!preg_match('/^[a-z][a-z0-9-]*$/', $rule['id']) || isset(Catalogue::RULES[$rule['id']])) {
                throw new \InvalidArgumentException("$where: the id must be new and use a-z, 0-9 and - only");
            }
            if (!in_array($rule['severity'] ?? Finding::MEDIUM, Finding::SEVERITIES, true)) {
                throw new \InvalidArgumentException("$where: severity is high, medium, low or note");
            }
            if (isset($rule['contains']) !== isset($rule['argument'])) {
                throw new \InvalidArgumentException("$where: argument and contains belong together");
            }
        }
        return new self($rules);
    }

    /**
     * @return array<string, string> Titles by id.
     */
    public function titles(): array
    {
        return array_column($this->rules, 'title', 'id');
    }

    /**
     * @return Finding[]
     */
    public function run(Analysis $analysis): array
    {
        $findings = [];
        foreach ($this->rules as $rule) {
            $units = self::units($analysis, (array) ($rule['in'] ?? []));
            foreach ($units as $unit) {
                $calls = $analysis->calls->calls($unit);
                foreach ((array) ($rule['unless'] ?? []) as $name) {
                    foreach ($calls as $call) {
                        if (self::is($call, (string) $name)) {
                            continue 3;
                        }
                    }
                }
                foreach ($calls as $call) {
                    if (self::is($call, $rule['call']) && self::hasText($analysis, $rule, $call, $unit)) {
                        $findings[] = new Finding(
                            $rule['id'],
                            $rule['severity'] ?? Finding::MEDIUM,
                            Finding::SUSPECTED,
                            $unit->file->path,
                            $call->line(),
                            rtrim($rule['title'], '.'),
                            $rule['call'],
                            [],
                            (string) ($rule['advice'] ?? '')
                        );
                    }
                }
            }
        }
        return $findings;
    }

    /**
     * Units that the named kinds of entry points reach, or all.
     *
     * @param array<mixed> $kinds
     * @return Unit[]
     */
    private static function units(Analysis $analysis, array $kinds): array
    {
        if ($kinds === []) {
            return array_values(array_filter(
                $analysis->code->units,
                static fn(Unit $unit): bool => !str_starts_with($unit->file->path, 'tests/')
            ));
        }
        $units = [];
        foreach ($analysis->entries as $entry) {
            if (in_array(strtolower($entry->kind->name), array_map(strtolower(...), array_map(strval(...), $kinds)), true)) {
                foreach ($analysis->guards->reached($entry) as $unit) {
                    $units[$unit->id] = $unit;
                }
            }
        }
        return array_values($units);
    }

    /**
     * "name" for a function, "->name" for a method of any object, "Class::name" for a method of a known class.
     */
    private static function is(Call $call, string $pattern): bool
    {
        $pattern = strtolower(trim($pattern));
        if (str_starts_with($pattern, '->')) {
            return $call->isMethod(substr($pattern, 2));
        }
        if (str_contains($pattern, '::')) {
            [$class, $name] = explode('::', ltrim($pattern, '\\'), 2);
            return $call->isMethod($name) && ltrim((string) $call->class, '\\') === $class;
        }
        return $call->isFunction($pattern);
    }

    /**
     * @param array<string, mixed> $rule
     */
    private static function hasText(Analysis $analysis, array $rule, Call $call, Unit $unit): bool
    {
        if (!isset($rule['argument'])) {
            return true;
        }
        // People count from one.
        $argument = $call->argument((int) $rule['argument'] - 1);
        if ($argument === null) {
            return false;
        }
        $value = $analysis->code->constant($argument, $unit->class);
        $texts = is_scalar($value) ? [(string) $value] : array_map(
            static fn(Node\Scalar\String_ $text): string => $text->value,
            (new NodeFinder())->findInstanceOf([$argument], Node\Scalar\String_::class)
        );
        foreach ($texts as $text) {
            if (stripos($text, (string) $rule['contains']) !== false) {
                return true;
            }
        }
        return false;
    }

    /**
     * Text of a rule that looks for the calls in the line of a finding.
     */
    public static function from(Analysis $analysis, Finding $finding): string
    {
        $best = null;
        foreach ($analysis->code->units as $unit) {
            foreach ($analysis->calls->calls($unit) as $call) {
                $isBetter = $best === null || $call->isDatabase() || ($call->target === null && $best->target !== null);
                $isHere = $unit->file->path === $finding->file && $call->line() === $finding->line;
                if ($isHere && $isBetter && $call->name !== '') {
                    $best = $call;
                }
            }
        }
        if ($best === null) {
            throw new \InvalidArgumentException("There is no call in $finding->file:$finding->line to make a rule from");
        }
        $name = $best->node instanceof Node\Expr\FuncCall ? $best->name
            : ($best->class !== null && !$best->isDatabase() ? "$best->class::$best->name" : "->$best->name");
        $rule = ['id' => "my-$finding->rule", 'title' => $finding->message, 'severity' => $finding->severity,
            'call' => $name];
        $argument = $best->argument(0);
        $text = $argument === null ? null : $analysis->code->constant($argument, null);
        if (is_string($text) && $text !== '') {
            $rule += ['argument' => 1, 'contains' => $text];
        }
        $rule += ['unless' => [], 'in' => [], 'advice' => $finding->advice];
        return "# Made from $finding->file:$finding->line. Remove what is too narrow, and name under \"unless\" the\n"
            . "# calls that make the code safe. \"in\" limits the rule to entry points such as page, ajax,\n"
            . "# webservice, task or files.\n"
            . Yaml::dump(['rules' => [$rule]], 4, 2, Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE);
    }
}
