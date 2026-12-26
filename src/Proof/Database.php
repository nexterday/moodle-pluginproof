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

/**
 * Kind of database of the throwaway site, with the commands for its container.
 */
enum Database: string
{
    case PostgreSql = 'pgsql';
    case MariaDb = 'mariadb';

    /**
     * Arguments for "docker run": the options, the image and what the server gets.
     *
     * @return array{list<string>, list<string>}
     */
    public function container(string $password): array
    {
        return match ($this) {
            self::PostgreSql => [
                ['-e', 'POSTGRES_USER=moodle', '-e', "POSTGRES_PASSWORD=$password", '--tmpfs', '/var/lib/postgresql/data'],
                ['postgres:17-alpine', '-c', 'fsync=off', '-c', 'synchronous_commit=off', '-c', 'full_page_writes=off'],
            ],
            self::MariaDb => [
                ['-e', 'MARIADB_DATABASE=moodle', '-e', 'MARIADB_USER=moodle', '-e', "MARIADB_PASSWORD=$password",
                    '-e', 'MARIADB_RANDOM_ROOT_PASSWORD=1', '--tmpfs', '/var/lib/mysql'],
                ['mariadb:11.4', '--character-set-server=utf8mb4', '--collation-server=utf8mb4_unicode_ci',
                    '--innodb-flush-log-at-trx-commit=0', '--skip-innodb-doublewrite'],
            ],
        };
    }

    /**
     * Succeeds as soon as the database can be used.
     *
     * @return list<string>
     */
    public function ready(): array
    {
        return match ($this) {
            // The first start of the image listens on the socket only, so the address is asked.
            self::PostgreSql => ['pg_isready', '-h', '127.0.0.1', '-U', 'moodle'],
            self::MariaDb => self::shell('mariadb -h 127.0.0.1 -umoodle -p"$MARIADB_PASSWORD" moodle -e "SELECT 1"'),
        };
    }

    /**
     * Reads SQL from the standard input.
     *
     * @return list<string>
     */
    public function load(): array
    {
        return match ($this) {
            self::PostgreSql => ['psql', '-q', '-U', 'moodle', '-d', 'moodle', '-v', 'ON_ERROR_STOP=1'],
            self::MariaDb => self::shell('mariadb -umoodle -p"$MARIADB_PASSWORD" moodle'),
        };
    }

    /**
     * Writes everything as SQL.
     *
     * @return list<string>
     */
    public function dump(): array
    {
        return match ($this) {
            self::PostgreSql => ['pg_dump', '-U', 'moodle', 'moodle'],
            self::MariaDb => self::shell('mariadb-dump -umoodle -p"$MARIADB_PASSWORD" --single-transaction moodle'),
        };
    }

    /**
     * Keeps a copy of all data in the container.
     *
     * @return list<string>
     */
    public function keep(): array
    {
        return match ($this) {
            self::PostgreSql => ['pg_dump', '-U', 'moodle', '-Fc', '-Z', '0', '-f', '/tmp/kept', 'moodle'],
            self::MariaDb => self::shell('mariadb-dump -umoodle -p"$MARIADB_PASSWORD" --single-transaction moodle'
                . ' > /tmp/kept'),
        };
    }

    /**
     * Goes back to the copy.
     *
     * @return list<string>
     */
    public function restore(): array
    {
        return match ($this) {
            self::PostgreSql => self::shell('dropdb --force -U moodle moodle && createdb -U moodle moodle'
                . ' && pg_restore -U moodle -d moodle /tmp/kept'),
            self::MariaDb => self::shell('mariadb -umoodle -p"$MARIADB_PASSWORD" moodle < /tmp/kept'),
        };
    }

    /**
     * @return list<string>
     */
    private static function shell(string $command): array
    {
        return ['sh', '-c', $command];
    }
}
