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

namespace PluginProof\Proof;

use PluginProof\Plugin\Plugin;

/**
 * A Moodle site that is made for one run and removed afterwards.
 *
 * The code of the plugin runs in a container that has no outside network, no folder of the computer and no secrets.
 */
final class Site
{
    private const WEB = 'moodlehq/moodle-php-apache:8.3';
    private const BROWSER = 'selenium/standalone-chromium:4';
    private const COMPOSER = 'composer:2';

    private readonly string $run;
    private readonly string $password;

    /** @var string[] Containers of this run, by the names given below. */
    private array $containers = [];
    private bool $hasNetwork = false;

    /** @var string[] Temporary files. */
    private array $files = [];

    /**
     * @param string $moodle Git checkout of Moodle.
     * @param callable(string): void $say Gets a line about the progress.
     */
    public function __construct(
        private readonly Docker $docker,
        private readonly string $moodle,
        private readonly mixed $say,
        private readonly Database $database = Database::PostgreSql
    ) {
        $this->run = 'pluginproof-' . bin2hex(random_bytes(5));
        $this->password = bin2hex(random_bytes(12));
        if (!is_file("$moodle/version.php") && !is_file("$moodle/public/version.php")) {
            throw new \InvalidArgumentException("There is no Moodle in $moodle");
        }
    }

    private function hasPublic(): bool
    {
        return is_dir("$this->moodle/public");
    }

    public function start(Plugin $plugin): void
    {
        ($this->say)('Starting the containers');
        $this->docker->run(['network', 'create', '--internal', '--label', "pluginproof=$this->run", $this->run]);
        $this->hasNetwork = true;
        $limits = $this->limits();
        $this->containers[] = "$this->run-db";
        [$options, $server] = $this->database->container($this->password);
        $this->docker->run(['run', '-d', '--name', "$this->run-db", ...$limits, ...$options, ...$server]);
        $this->containers[] = "$this->run-web";
        $root = $this->hasPublic() ? '/var/www/html/public' : '/var/www/html';
        $this->docker->run(['run', '-d', '--name', "$this->run-web", ...$limits, '-e', "APACHE_DOCUMENT_ROOT=$root",
            '-e', "PLUGINPROOF_RUN=$this->run", '-e', "PLUGINPROOF_DB=$this->run-db",
            '-e', "PLUGINPROOF_HOST=$this->run-web", '-e', 'PLUGINPROOF_DBTYPE=' . $this->database->value,
            // Nothing is sent. Each mail becomes a file.
            '-e', 'PHP_INI-sendmail_path=sh /tmp/pluginproof/sendmail.sh',
            '-e', "PLUGINPROOF_PASSWORD=$this->password", self::WEB]);

        ($this->say)('Copying Moodle');
        $this->copy($this->archive($this->moodle), '/var/www/html');
        if (is_file("$this->moodle/composer.lock")) {
            $this->copy($this->vendor(), '/var/www/html');
        }
        $scripts = dirname(__DIR__, 2) . '/resources/site';
        $this->exec(['mkdir', '-p', '/tmp/pluginproof', '/var/www/moodledata', '/var/www/phpunitdata'], 'root');
        $this->putText((string) file_get_contents("$scripts/config.php"), '/var/www/html/config.php');
        $service = (string) file_get_contents("$scripts/service.php");
        $this->putText($service, $this->root() . '/pluginproofservice.php');
        foreach (['start', 'seed', 'arguments', 'probe', 'browser', 'messages', 'roundtrip'] as $name) {
            if (is_file("$scripts/$name.php")) {
                $this->putText((string) file_get_contents("$scripts/$name.php"), "/tmp/pluginproof/$name.php");
            }
        }
        $this->putText((string) file_get_contents("$scripts/sendmail.sh"), '/tmp/pluginproof/sendmail.sh');
        $this->exec(['mkdir', '-p', '/tmp/pluginproof/mail'], 'root');
        $own = ['/var/www/moodledata', '/var/www/phpunitdata', '/tmp/pluginproof'];
        $this->exec(['chown', '-R', 'www-data:www-data', ...$own], 'root');
        for ($try = 0; $this->docker->attempt(['exec', "$this->run-db", ...$this->database->ready()])[0] !== 0; $try++) {
            if ($try > 90) {
                throw new \RuntimeException('The database did not start');
            }
            sleep(1);
        }
    }

    /**
     * @return list<string>
     */
    private function limits(): array
    {
        return ['--label', "pluginproof=$this->run", '--network', $this->run, '--memory', '2g', '--pids-limit', '512',
            '--security-opt', 'no-new-privileges'];
    }

    /**
     * Starts a browser in the closed network.
     *
     * @return bool False when it cannot be used on this computer.
     */
    public function startBrowser(): bool
    {
        $name = "$this->run-browser";
        $this->containers[] = $name;
        $start = ['run', '-d', '--name', $name, ...$this->limits(), '--shm-size', '512m', self::BROWSER];
        // The first time the image has to be downloaded.
        if ($this->docker->attempt($start, null, null, 1800)[0] !== 0) {
            return false;
        }
        for ($try = 0; $try < 60; $try++) {
            $text = $this->docker->attempt(['exec', "$this->run-web", 'curl', '-s', "http://$name:4444/status"])[1];
            if (preg_match('/"ready":\s*true/', $text)) {
                return true;
            }
            sleep(1);
        }
        return false;
    }

    /**
     * Keeps a copy of the database, so that something can be tried that changes data.
     */
    public function keep(): void
    {
        $this->docker->run(['exec', "$this->run-db", ...$this->database->keep()]);
    }

    /**
     * Goes back to the copy of the database.
     */
    public function restore(): void
    {
        $this->docker->run(['exec', "$this->run-db", ...$this->database->restore()]);
        $this->exec(['php', '/var/www/html/admin/cli/purge_caches.php']);
    }

    public function install(Plugin $plugin): void
    {
        $isUsual = $this->database === Database::PostgreSql;
        $cached = $this->cache($isUsual ? 'site' : "site-{$this->database->value}") . '.sql';
        $database = ['exec', '-i', "$this->run-db"];
        if (is_file($cached)) {
            ($this->say)('Loading an empty site');
            $this->docker->run([...$database, ...$this->database->load()], $cached);
        } else {
            ($this->say)('Installing Moodle, only the first time');
            $this->installEmpty();
            $this->docker->run([...$database, ...$this->database->dump()], null, "$cached.$this->run");
            rename("$cached.$this->run", $cached);
        }
        ($this->say)('Installing the plugin');
        $this->copy($this->tar($plugin->root), $this->directory($plugin));
        $text = $this->exec(['php', '/var/www/html/admin/cli/upgrade.php', '--non-interactive', '--allow-unstable']);
        if (preg_match('/^(Debug info|Default exception handler|!!!).*/m', $text, $match)) {
            throw new \RuntimeException("The installation failed: $match[0]");
        }
    }

    /**
     * Beginning of the name of a file that is kept for this version of Moodle.
     */
    private function cache(string $what): string
    {
        $home = getenv('XDG_CACHE_HOME') ?: getenv('HOME') . '/.cache';
        @mkdir("$home/pluginproof", 0755, true);
        $commit = trim((string) shell_exec('git -C ' . escapeshellarg($this->moodle) . ' rev-parse HEAD'));
        return "$home/pluginproof/$what-" . substr($commit, 0, 16);
    }

    private function installEmpty(): void
    {
        $text = $this->exec(['php', '/var/www/html/admin/cli/install_database.php', '--agree-license', '--adminuser=admin',
            "--adminpass=$this->password", '--adminemail=admin@example.com', '--fullname=PluginProof', '--shortname=pp']);
        if (preg_match('/^(Debug info|Default exception handler).*/m', $text, $match)) {
            throw new \RuntimeException("The installation failed: $match[0]");
        }
    }

    /**
     * Directory of the plugin in the container.
     */
    public function directory(Plugin $plugin): string
    {
        $types = json_decode((string) file_get_contents("$this->moodle/lib/components.json"), true)['plugintypes'] ?? [];
        $sub = ['quizaccess' => 'mod/quiz/accessrule', 'quiz' => 'mod/quiz/report',
            'assignsubmission' => 'mod/assign/submission', 'assignfeedback' => 'mod/assign/feedback',
            'tiny' => 'lib/editor/tiny/plugins', 'logstore' => 'admin/tool/log/store',
            'booktool' => 'mod/book/tool', 'forumreport' => 'mod/forum/report', 'workshopform' => 'mod/workshop/form'];
        $directory = $types[$plugin->type()] ?? $sub[$plugin->type()] ?? null;
        if (!is_string($directory)) {
            throw new \InvalidArgumentException("The type {$plugin->type()} cannot be installed by this tool");
        }
        $directory = (string) preg_replace('~^public/~', '', $directory);
        return '/var/www/html' . ($this->hasPublic() ? '/public' : '') . "/$directory/{$plugin->name()}";
    }

    /**
     * @param list<string> $command
     */
    public function exec(array $command, string $user = 'www-data', int $limit = 900): string
    {
        return $this->docker->run(['exec', '-u', $user, "$this->run-web", ...$command], null, null, $limit);
    }

    /**
     * @param list<string> $command
     * @return array{int, string}
     */
    public function attempt(array $command, int $limit = 900): array
    {
        return $this->docker->attempt(['exec', '-u', 'www-data', "$this->run-web", ...$command], null, null, $limit);
    }

    /**
     * Runs one of the scripts in resources/site.
     */
    public function script(string $name): void
    {
        $this->exec(['php', '-d', 'memory_limit=1G', "/tmp/pluginproof/$name.php"]);
    }

    /**
     * @param array<int|string, mixed> $data
     */
    public function write(string $name, array $data): void
    {
        $file = $this->temporary();
        file_put_contents($file, json_encode($data, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
        $this->put($file, "/tmp/pluginproof/$name.json");
    }

    /**
     * @return array<int|string, mixed>
     */
    public function read(string $name): array
    {
        $file = $this->temporary();
        $this->docker->run(['exec', "$this->run-web", 'cat', "/tmp/pluginproof/$name.json"], null, $file);
        $data = json_decode((string) file_get_contents($file), true);
        return is_array($data) ? $data : throw new \RuntimeException("The site returned no $name");
    }

    public function putText(string $content, string $target): void
    {
        $file = $this->temporary();
        file_put_contents($file, $content);
        $this->put($file, $target);
    }

    /**
     * Directory that the web server shows.
     */
    public function root(): string
    {
        return '/var/www/html' . ($this->hasPublic() ? '/public' : '');
    }

    /**
     * Writes a file into the container. Its owner is the web server.
     */
    public function put(string $file, string $target): void
    {
        $write = ['sh', '-c', 'cat > "$1" && chmod 644 "$1"', 'sh', $target];
        $this->docker->run(['exec', '-i', "$this->run-web", ...$write], $file);
    }

    private function copy(string $tar, string $target): void
    {
        $this->docker->run(['exec', "$this->run-web", 'mkdir', '-p', $target]);
        $this->docker->run(['exec', '-i', "$this->run-web", 'tar', '-x', '--no-same-owner', '-C', $target], $tar);
    }

    private function temporary(): string
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'pluginproof');
        $this->files[] = $file;
        return $file;
    }

    /**
     * Committed files of a checkout, without local settings.
     */
    private function archive(string $directory): string
    {
        $file = $this->temporary();
        self::call(['git', '-C', $directory, 'archive', '--format=tar', '-o', $file, 'HEAD']);
        return $file;
    }

    private function tar(string $directory): string
    {
        $file = $this->temporary();
        self::call(
            ['tar', '--exclude=.git', '--exclude=node_modules', '--no-xattrs', '-cf', $file, '-C', $directory, '.'],
            ['COPYFILE_DISABLE' => '1']
        );
        return $file;
    }

    /**
     * Libraries of Moodle. They are loaded once, in a container that never sees the plugin, and kept for the next run.
     */
    private function vendor(): string
    {
        $home = getenv('XDG_CACHE_HOME') ?: getenv('HOME') . '/.cache';
        $file = "$home/pluginproof/vendor-" . md5_file("$this->moodle/composer.lock") . '.tar';
        if (is_file($file)) {
            return $file;
        }
        ($this->say)('Loading the libraries of Moodle, only the first time');
        @mkdir(dirname($file), 0755, true);
        $part = "$file.$this->run";
        $source = $this->temporary();
        self::call(['tar', '-cf', $source, '-C', $this->moodle, 'composer.json', 'composer.lock']);
        $install = 'composer install --no-interaction --no-scripts --no-plugins --ignore-platform-reqs --quiet';
        $this->docker->run(['run', '--rm', '-i', '--label', "pluginproof=$this->run", self::COMPOSER, 'sh', '-c',
            "cd /app && tar -x && $install 1>&2 && tar -c vendor"], $source, $part);
        rename($part, $file);
        return $file;
    }

    /**
     * @param list<string> $command
     * @param array<string, string> $environment
     */
    private static function call(array $command, array $environment = []): void
    {
        $process = proc_open($command, [2 => ['pipe', 'w']], $pipes, null, [...getenv(), ...$environment]);
        $errors = is_resource($process) ? (string) stream_get_contents($pipes[2]) : '';
        if (!is_resource($process) || proc_close($process) !== 0) {
            throw new \RuntimeException("$command[0] failed: " . trim($errors));
        }
    }

    /**
     * Removes everything of this run and nothing else.
     */
    public function remove(): void
    {
        foreach ($this->containers as $name) {
            $this->docker->attempt(['rm', '-f', '-v', $name]);
        }
        $this->containers = [];
        if ($this->hasNetwork) {
            $this->docker->attempt(['network', 'rm', $this->run]);
            $this->hasNetwork = false;
        }
        foreach ($this->files as $file) {
            @unlink($file);
        }
        $this->files = [];
    }
}
