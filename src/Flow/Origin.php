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

/**
 * Where a value comes from and which way it took.
 */
final class Origin
{
    public const REQUEST = 'request';
    public const PERSON = 'person';
    public const RECORD = 'record';

    /** Names that Moodle cleans when they are saved, such as those of courses. */
    public const CLEANED = 'cleaned';

    public const CORE = 'core';

    /** Beginning of the text for fields of Moodle forms. */
    public const FORM = 'The form field';

    private const MAX_STEPS = 12;

    /**
     * @param string $category One of the constants.
     * @param string $text Description for the report.
     * @param bool $certain False when the tool had to assume what is stored in a field.
     * @param Step[] $steps
     * @param bool $anchored The text stands behind a fixed beginning, such as https://example.org/.
     */
    public function __construct(
        public readonly string $category,
        public readonly string $text,
        public readonly string $file,
        public readonly int $line,
        public readonly bool $certain = true,
        public readonly array $steps = [],
        public readonly bool $anchored = false,
    ) {
    }

    public function through(string $text, string $file, int $line): self
    {
        $last = $this->steps[count($this->steps) - 1] ?? null;
        $repeated = $last !== null && $last->file === $file && $last->line === $line && $last->text === $text;
        if ($repeated || count($this->steps) >= self::MAX_STEPS) {
            return $this;
        }
        $steps = [...$this->steps, new Step($text, $file, $line)];
        return new self($this->category, $this->text, $this->file, $this->line, $this->certain, $steps, $this->anchored);
    }

    public function anchored(): self
    {
        return new self($this->category, $this->text, $this->file, $this->line, $this->certain, $this->steps, true);
    }

    /**
     * The same value after a step that the tool had to guess.
     */
    public function doubtful(): self
    {
        if (!$this->certain) {
            return $this;
        }
        return new self($this->category, $this->text, $this->file, $this->line, false, $this->steps, $this->anchored);
    }

    public function key(): string
    {
        return $this->category . '|' . $this->text;
    }
}
