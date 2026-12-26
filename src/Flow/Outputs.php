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

use PluginProof\Entry\KeyedPlaces;
use PluginProof\Finding\Collector;
use PluginProof\Finding\Finding;
use PluginProof\Template\HtmlContext;

/**
 * Decides whether a value may be printed at a place, and reports it when not.
 */
final class Outputs
{
    /** @var array<string, Value> What scripts read from each data attribute. */
    private array $attributes = [];

    /** @var array<string, Value> */
    private array $previous = [];

    /** @var array<string, string> Template that was reported by the place of the mistake. */
    private array $mistakes = [];

    /** @var array<string, int> Line that printed a text first. */
    private array $printed = [];

    /** @var array<string, true> Attributes that some place fills with harmless text. */
    private array $harmless = [];

    public function __construct(public readonly Collector $findings, private readonly KeyedPlaces $keyed)
    {
    }

    public function nextPass(): void
    {
        $this->previous = $this->attributes;
        $this->attributes = [];
    }

    /**
     * What a script reads from an attribute, after decoding by the browser.
     */
    public function attribute(string $name): ?Value
    {
        $value = $this->previous[$name] ?? $this->attributes[$name] ?? null;
        if ($value === null || !isset($this->harmless[$name])) {
            return $value;
        }
        // Another place fills the same attribute with escaped text, and the script may only run there.
        $doubtful = clone $value;
        $doubtful->states = array_map(static fn(Origin $o): Origin => $o->doubtful(), $value->states);
        return $doubtful;
    }

    public function rememberAttribute(string $name, Value $value): void
    {
        $this->attributes[$name] = Value::join($this->attributes[$name] ?? null, $value);
        if (array_intersect(array_keys($value->flatStates()), [Value::RAW, Value::ENTITY, Value::UNKNOWN]) === []) {
            $this->harmless[$name] = true;
        }
    }

    /**
     * Something is added to the page as HTML.
     *
     * @param string $how Description of the place, such as "echo" or "innerHTML".
     */
    public function html(Value $value, string $how, string $file, int $line): void
    {
        $states = $value->flatStates();
        if (isset($states[Value::RAW])) {
            $origin = $states[Value::RAW];
            $this->report(
                'xss-html',
                $origin,
                "$origin->text is added to the page as HTML by $how",
                $how,
                $file,
                $line,
                'Escape it with s() or format it with format_string() or format_text().'
            );
        } elseif (isset($states[Value::ENTITY])) {
            $origin = $states[Value::ENTITY];
            $this->report(
                'xss-entity',
                $origin,
                "$origin->text is added to the page as HTML by $how after the browser has "
                . 'decoded it once. s() and {{name}} keep numeric entities, so "&#60;" becomes a tag',
                $how,
                $file,
                $line,
                'Escape it with htmlspecialchars() for the attribute and print it with three braces, '
                . 'or add it to the page as text.'
            );
        }
    }

    /**
     * A variable is printed by a template.
     */
    public function printed(Value $value, bool $escape, HtmlContext $context, string $name, string $file, int $line): void
    {
        $data = $context->state === HtmlContext::ATTRIBUTE && str_starts_with($context->attribute, 'data-');
        if ($data && $context->before === '') {
            $decoded = $value->text(
                static fn(string $s): string => Value::decode($escape ? Value::escape($s) : $s),
                "stored in the attribute $context->attribute",
                $file,
                $line
            );
            $decoded->json = $value->json;
            $this->rememberAttribute($context->attribute, $decoded);
        }
        if ($value->json !== null) {
            if (!$escape && $context->state === HtmlContext::ATTRIBUTE) {
                $origin = $value->json->flatStates()[Value::RAW] ?? $value->json->flatStates()[Value::HTML]
                    ?? $value->json->flatStates()[Value::FORMATTED] ?? null;
                $this->breakout($origin, $context, $name, $file, $line);
            }
            return;
        }
        foreach ($value->flatStates() as $state => $origin) {
            if ($state === Value::UNKNOWN) {
                continue;
            }
            $this->state($escape ? Value::escape($state) : $state, $origin, $context, $name, $file, $line, $data);
        }
    }

    private function state(
        string $state,
        Origin $origin,
        HtmlContext $context,
        string $name,
        string $file,
        int $line,
        bool $data
    ): void {
        $levels = Value::levels($state);
        $bare = $levels === 0;
        $core = Value::inner($state);
        $twice = $levels > 1 || ($levels === 1 && in_array($core, [Value::HTML, Value::FORMATTED], true));
        switch ($context->state) {
            case HtmlContext::ELEMENT:
                if (in_array($state, Value::UNSAFE, true)) {
                    $this->report(
                        'xss-html',
                        $origin,
                        "$origin->text is printed without escaping by {{{{$name}}}}",
                        $name,
                        $file,
                        $line,
                        "Print it with {{{$name}}}, or format it with format_string() before."
                    );
                } elseif ($twice) {
                    $this->twice($origin, $name, $file, $line);
                }
                break;
            case HtmlContext::ATTRIBUTE:
                if (str_starts_with($context->attribute, 'on')) {
                    $this->report(
                        'xss-script',
                        $origin,
                        "$origin->text is placed in the event handler "
                        . "$context->attribute, where escaping for HTML does not protect",
                        $name,
                        $file,
                        $line,
                        'Read the value from a data attribute in a script instead.'
                    );
                } elseif ($bare || $context->unquoted()) {
                    $this->breakout($origin, $context, $name, $file, $line);
                } elseif (
                    in_array($context->attribute, ['href', 'src', 'action', 'formaction', 'data'], true)
                    // Browsers do not run javascript: as the address of a picture, a film or a sound.
                    && !in_array($context->tag, ['img', 'video', 'audio', 'source', 'track'], true)
                    && $context->before === '' && in_array($core, [Value::RAW, Value::PLAIN], true)
                    && !in_array($origin->category, [Origin::PERSON, Origin::CLEANED], true) && !$origin->anchored
                ) {
                    $this->report(
                        'unsafe-link',
                        // Many plugins look at an address before they store it.
                        $origin->category === Origin::RECORD ? $origin->doubtful() : $origin,
                        "$origin->text is used as address in $context->attribute "
                        . 'and may start with javascript:',
                        $name,
                        $file,
                        $line,
                        'Accept http and https only, for example with clean_param($url, PARAM_URL).'
                    );
                } elseif ($twice && !$data) {
                    $this->twice($origin, $name, $file, $line);
                }
                break;
            case HtmlContext::TAG:
                $this->breakout($origin, $context, $name, $file, $line);
                break;
            case HtmlContext::SCRIPT:
                if ($bare) {
                    $this->report(
                        'xss-script',
                        $origin,
                        "$origin->text is written into a script by {{{{$name}}}}",
                        $name,
                        $file,
                        $line,
                        'Pass it as a parameter of js_call_amd() or with the quote helper.'
                    );
                }
                break;
        }
    }

    /**
     * A value that can end the attribute it stands in.
     */
    public function breakout(?Origin $origin, HtmlContext $context, string $name, string $file, int $line): void
    {
        if ($origin === null) {
            return;
        }
        $place = $context->attribute === '' ? 'a tag' : "the attribute $context->attribute";
        $this->report(
            'xss-attribute',
            $origin,
            "$origin->text is printed in $place without escaping quotation marks",
            $name,
            $file,
            $line,
            'Use s() or {{name}} here. format_string() keeps quotation marks.'
        );
    }

    private function twice(Origin $origin, string $name, string $file, int $line): void
    {
        $this->findings->add(new Finding(
            'double-escaping',
            Finding::NOTE,
            $origin->certain ? Finding::TRACED : Finding::SUSPECTED,
            $file,
            $line,
            "$origin->text is escaped twice: \"A & B\" shows as \"A &amp; B\"",
            $name . ' ' . $origin->text,
            [new Step($origin->text, $origin->file, $origin->line), ...$origin->steps],
            "Print it with {{{{$name}}}}, or use format_string() with the option 'escape' => false."
        ));
    }

    /**
     * A tag that is put together wrongly at one place and printed by twenty templates is one mistake.
     */
    private function isKnownMistake(string $rule, Origin $origin, string $file): bool
    {
        if (!str_ends_with($file, '.mustache') || !$this->findings->isActive()) {
            return false;
        }
        foreach ($origin->steps as $step) {
            if (str_starts_with($step->text, 'placed in ') && str_ends_with($step->file, '.php')) {
                $key = "$rule|$step->file|$step->line|$origin->text|" . ($origin->certain ? 1 : 0);
                $this->mistakes[$key] ??= $file;
                return $this->mistakes[$key] !== $file;
            }
        }
        return false;
    }

    /**
     * A block that adds ten lines to the same text prints the first of them ten times.
     */
    private function isPrintedAgain(string $rule, Origin $origin, string $file, int $line): bool
    {
        if (!$this->findings->isActive()) {
            return false;
        }
        foreach ($origin->steps as $step) {
            if ($step->text === 'placed in HTML' && $step->file === $file) {
                $key = "$rule|$file|$step->line|$origin->text|" . ($origin->certain ? 1 : 0);
                $this->printed[$key] ??= $line;
                return $this->printed[$key] !== $line;
            }
        }
        return false;
    }

    public function report(
        string $rule,
        Origin $origin,
        string $message,
        string $subject,
        string $file,
        int $line,
        string $advice
    ): void {
        if ($this->isKnownMistake($rule, $origin, $file) || $this->isPrintedAgain($rule, $origin, $file, $line)) {
            return;
        }
        // Without the session key nobody else can send this value.
        $isDirect = $origin->category === Origin::REQUEST && str_starts_with($rule, 'xss-');
        $isForm = str_starts_with($origin->text, Origin::FORM);
        if ($isDirect && ($isForm || $this->keyed->has($origin->file, $origin->line) || $this->keyed->has($file, $line))) {
            $origin = $origin->doubtful();
        }
        $severity = match (true) {
            // A form asks for the session key, so only the person who fills it in can send something.
            str_starts_with($rule, 'xss-') && str_starts_with($origin->text, Origin::FORM) => Finding::MEDIUM,
            $origin->category === Origin::REQUEST => Finding::HIGH,
            // Moodle strips tags from names, but not everything that writes to the table of users does.
            in_array($origin->category, [Origin::PERSON, Origin::CLEANED], true) && $rule === 'xss-html'
                => str_ends_with($file, '.js') ? Finding::LOW : Finding::NOTE,
            default => Finding::MEDIUM,
        };
        $this->findings->add(new Finding(
            $rule,
            $severity,
            $origin->certain ? Finding::TRACED : Finding::SUSPECTED,
            $file,
            $line,
            $message,
            $subject . ' ' . $origin->text,
            [new Step($origin->text, $origin->file, $origin->line), ...$origin->steps],
            $advice
        ));
    }
}
