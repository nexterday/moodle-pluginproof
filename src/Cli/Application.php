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

namespace PluginProof\Cli;

use PluginProof\Analysis;
use PluginProof\Core\Builder;
use PluginProof\Finding\Baseline;
use PluginProof\Finding\Finding;
use PluginProof\Finding\Result;
use PluginProof\Finding\Settings;
use PluginProof\Plugin\Plugin;
use PluginProof\Plugin\PluginFinder;
use PluginProof\Proof\Database;
use PluginProof\Proof\Docker;
use PluginProof\Proof\GuardTest;
use PluginProof\Proof\LeakTest;
use PluginProof\Proof\ProofResult;
use PluginProof\Proof\Site;
use PluginProof\Report\Badge;
use PluginProof\Report\FindingsJson;
use PluginProof\Report\FindingsText;
use PluginProof\Report\GitHub;
use PluginProof\Report\ReleaseDiff;
use PluginProof\Report\Sarif;
use PluginProof\Rule\LibraryRules;
use PluginProof\Rule\OwnRules;
use PluginProof\Report\TableText;
use PluginProof\Scan;

/**
 * The command line program.
 */
final class Application
{
    public const VERSION = '0.1.0-dev';

    private const HELP = <<<'TEXT'
        PluginProof, a security scanner for Moodle plugins

        Usage:
          pluginproof scan <path>                         Look for faults
          pluginproof table <path> [--format=text|json]   List all entry points with their access checks
          pluginproof prove <path> --moodle=<directory>   Run the plugin on a throwaway site (needs Docker)
          pluginproof guards <path> --moodle=<directory>  Find checks that no test of the plugin looks after (needs Docker)
          pluginproof make-rule <path> --finding=<file>:<line>   Make a rule of your own from a finding
          pluginproof diff <old> <new>                    Compare access and personal data of two releases
          pluginproof baseline <path> [--out=<file>]      Write a file with all present findings
          pluginproof --version
          pluginproof --help

        <path> is the directory of a plugin, or a directory with several plugins.

        Options of scan:
          --format=text|json|sarif|github   Form of the result
          --baseline=<file>                 Do not report findings of this file
          --config=<file>|none              Accepted findings, instead of .pluginproof.yml in the plugin
          --level=traced                    Leave out findings that are only suspected
          --fail-on=low|medium|high|note    Lowest severity for exit code 1, low if not given
          --summary=<file>                  Add a summary in Markdown to this file
          --rules=<file>                    Your own rules in YAML, see docs/own-rules.md
          --badge=<file>                    Write a file for a badge of shields.io, not in pull requests
          --online                          Ask osv.dev for known faults of libraries (sends name and version)
          --root=<directory>                Directory that paths in sarif and github start from

        Options of prove and guards:
          --database=pgsql|mariadb          Database of the throwaway site
          --no-browser                      Do not open the pages in a browser (prove)
          --limit=<number>                  Checks to take away, 25 if not given (guards)

        Exit codes: 0 nothing above the limit, 1 findings, 2 the check itself failed.

        TEXT;

    /**
     * @param resource $output
     * @param resource $errors
     */
    public function __construct(private readonly mixed $output = STDOUT, private readonly mixed $errors = STDERR)
    {
    }

    /**
     * @param string[] $arguments Without the name of the program.
     * @return int 0 without findings, 1 with findings, 2 when the check itself failed.
     */
    public function run(array $arguments): int
    {
        try {
            $options = Options::parse($arguments);
            return match ($options->command) {
                'table' => $this->table($options),
                'scan' => $this->scan($options),
                'baseline' => $this->baseline($options),
                'diff' => $this->diff($options),
                'prove' => $this->prove($options),
                'guards' => $this->guards($options),
                'make-rule' => $this->makeRule($options),
                'core-data' => $this->coreData($options),
                'version' => $this->write('PluginProof ' . self::VERSION . "\n"),
                'help' => $this->write(self::HELP),
                default => throw new \InvalidArgumentException("Unknown command: $options->command"),
            };
        } catch (\InvalidArgumentException | \RuntimeException $error) {
            fwrite($this->errors, $error->getMessage() . "\n");
            return 2;
        }
    }

    private function table(Options $options): int
    {
        $options->allow('format');
        $options->oneOf('format', ['text', 'json']);
        $json = [];
        foreach ($this->plugins($options->path()) as $plugin) {
            $analysis = new Analysis($plugin);
            if ($options->get('format', 'text') === 'json') {
                $json[] = [
                    'component' => $plugin->component,
                    'release' => $plugin->release,
                    'entries' => array_map(static fn($row): array => $row->toArray(), $analysis->table),
                    'unread' => $analysis->code->errors,
                    'unresolved' => $analysis->unresolved,
                ];
            } else {
                $this->write(TableText::render($analysis) . "\n");
            }
        }
        if ($options->get('format', 'text') === 'json') {
            $this->write(json_encode($json, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
                | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        }
        return 0;
    }

    /**
     * Reads Moodle itself. Only needed when a new version of Moodle is out.
     */
    private function coreData(Options $options): int
    {
        $options->allow();
        $version = (new Builder())->build($options->path(), dirname(__DIR__, 2) . '/data/core');
        return $this->write("Data for Moodle $version written\n");
    }

    private function scan(Options $options): int
    {
        $options->allow(
            'format',
            'baseline',
            'config',
            'fail-on',
            'level',
            'summary',
            'root',
            'online',
            'rules',
            'badge'
        );
        $format = $options->oneOf('format', ['text', 'json', 'sarif', 'github']);
        $limit = $options->oneOf('fail-on', [Finding::LOW, ...Finding::SEVERITIES]);
        $level = $options->oneOf('level', ['', Finding::TRACED]);
        $results = $this->results($options, $level);
        $root = $options->get('root', $options->path());
        $this->write(match ($format) {
            'json' => FindingsJson::render($results),
            'sarif' => Sarif::render($results, $root),
            'github' => GitHub::annotations($results, $root),
            default => implode("\n", array_map(FindingsText::render(...), $results)),
        });
        if ($options->has('summary')) {
            $this->save($options->get('summary'), GitHub::summary($results), true);
        }
        if ($options->has('badge') && Badge::isAllowed()) {
            $this->save($options->get('badge'), Badge::render($results, self::VERSION));
        }
        foreach ($results as $result) {
            if ($result->exceeds($limit)) {
                return 1;
            }
        }
        return 0;
    }

    /**
     * @return Result[]
     */
    private function results(Options $options, string $level = ''): array
    {
        $baseline = $options->has('baseline') ? Baseline::load($options->get('baseline')) : Baseline::none();
        $ask = $options->has('online') ? LibraryRules::osv(...) : null;
        $rules = $options->has('rules') ? OwnRules::load($this->existing($options->get('rules'))) : OwnRules::none();
        $results = [];
        foreach ($this->plugins($options->path()) as $plugin) {
            $own = $plugin->path(Settings::FILE);
            $settings = match (true) {
                $options->get('config') === 'none' => Settings::none(),
                $options->has('config') => Settings::load($this->existing($options->get('config'))),
                $own !== null => Settings::load($own),
                default => Settings::none(),
            };
            $results[] = new Result(new Scan($plugin, $ask, $rules), $baseline, $settings, $level);
        }
        return $results;
    }

    /**
     * Writes a baseline with everything that is found now.
     */
    private function baseline(Options $options): int
    {
        $options->allow('out', 'config');
        $plugins = [];
        $count = 0;
        foreach ($this->results($options) as $result) {
            $plugins[$result->plugin->component] = $result->open;
            $count += count($result->open);
        }
        $out = $options->get('out', 'pluginproof-baseline.json');
        $this->save($out, Baseline::write($plugins));
        return $this->write("$count findings written to $out\n");
    }

    /**
     * Writes a rule that looks for the fault of one finding in other plugins.
     */
    private function makeRule(Options $options): int
    {
        $options->allow('finding');
        [$file, $line] = explode(':', $options->get('finding')) + ['', ''];
        $number = max(0, (int) $line);
        foreach ($this->plugins($options->path()) as $plugin) {
            $scan = new Scan($plugin);
            foreach ($scan->findings as $finding) {
                if ($finding->file === $file && $finding->line === $number) {
                    return $this->write(OwnRules::from($scan->analysis, $finding));
                }
            }
            if ($number > 0 && $plugin->read($file) !== '') {
                // A fault that somebody found by reading and not with this tool.
                $text = 'Describe the fault here';
                $own = new Finding('rule', Finding::MEDIUM, Finding::SUSPECTED, $file, $number, $text, '');
                return $this->write(OwnRules::from($scan->analysis, $own));
            }
        }
        throw new \InvalidArgumentException('Name the place with --finding=<file>:<line>, as in the report');
    }

    private function diff(Options $options): int
    {
        $options->allow();
        $old = $this->plugins($options->path());
        $new = $this->plugins($options->path(1));
        foreach ($new as $plugin) {
            foreach ($old as $before) {
                if ($before->component === $plugin->component) {
                    $this->write(ReleaseDiff::render(new Scan($before), new Scan($plugin)) . "\n");
                    continue 2;
                }
            }
            $this->write("# $plugin->component: new in this release\n\n");
        }
        return 0;
    }

    /**
     * Runs the plugin on a throwaway site.
     */
    private function prove(Options $options): int
    {
        $options->allow('moodle', 'database', 'no-browser', 'format', 'fail-on');
        $withBrowser = !$options->has('no-browser');
        $run = static function (Analysis $analysis, Site $site, callable $say) use ($withBrowser): ProofResult {
            $say('Opening everything as different people');
            $test = new LeakTest($analysis, $site);
            $test->run($withBrowser);
            $done = "$test->requests requests sent" . ($withBrowser ? ", $test->visits pages opened in a browser" : '');
            return new ProofResult($analysis->plugin, $test->findings, $test->gaps, $done);
        };
        return $this->onSite($options, $run);
    }

    /**
     * Finds checks that no test of the plugin looks after.
     */
    private function guards(Options $options): int
    {
        $options->allow('moodle', 'database', 'format', 'fail-on', 'limit');
        $limit = max(1, (int) $options->get('limit', '25'));
        return $this->onSite($options, function (Analysis $analysis, Site $site, callable $say) use ($limit): ProofResult {
            $test = new GuardTest($analysis, $site, $say);
            $test->run($limit);
            return new ProofResult($analysis->plugin, $test->findings, $test->gaps, "$test->tried checks taken away");
        });
    }

    /**
     * @param callable(Analysis, Site, callable(string): void): ProofResult $test
     */
    private function onSite(Options $options, callable $test): int
    {
        $format = $options->oneOf('format', ['text', 'json']);
        $limit = $options->oneOf('fail-on', [Finding::LOW, ...Finding::SEVERITIES]);
        $plugins = $this->plugins($options->path());
        if (count($plugins) !== 1) {
            throw new \InvalidArgumentException('Choose the directory of one plugin');
        }
        if (!$options->has('moodle')) {
            throw new \InvalidArgumentException('Name a git checkout of Moodle with --moodle=<directory>');
        }
        $database = Database::from($options->oneOf('database', array_column(Database::cases(), 'value')));
        $start = microtime(true);
        $say = function (string $line) use ($start): void {
            @fwrite($this->errors, sprintf("%4d s  %s\n", microtime(true) - $start, $line));
        };
        $site = new Site(new Docker(), rtrim($options->get('moodle'), '/'), $say, $database);
        if (function_exists('pcntl_async_signals')) {
            // exit() runs the function below, which removes the containers.
            $stop = static fn() => exit(2);
            pcntl_async_signals(true);
            pcntl_signal(SIGINT, $stop);
            pcntl_signal(SIGTERM, $stop);
        }
        register_shutdown_function($site->remove(...));
        try {
            $site->start($plugins[0]);
            $site->install($plugins[0]);
            $result = $test(new Analysis($plugins[0]), $site, $say);
        } finally {
            $site->remove();
        }
        $this->write($format === 'json' ? $result->json() : $result->text());
        return $result->exceeds($limit) ? 1 : 0;
    }

    private function existing(string $path): string
    {
        return is_file($path) ? $path : throw new \InvalidArgumentException("There is no file $path");
    }

    private function save(string $path, string $content, bool $append = false): void
    {
        if (@file_put_contents($path, $content, $append ? FILE_APPEND : 0) === false) {
            throw new \InvalidArgumentException("The file $path cannot be written");
        }
    }

    /**
     * @return Plugin[]
     */
    private function plugins(string $path): array
    {
        $plugins = PluginFinder::find($path);
        return $plugins !== [] ? $plugins : throw new \InvalidArgumentException("No plugin found in $path");
    }

    private function write(string $text): int
    {
        @fwrite($this->output, $text);
        return 0;
    }
}
