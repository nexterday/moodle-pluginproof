# PluginProof

A security scanner for Moodle plugins with fixed rules. It reads the code, and if you like, it also runs the plugin on
a throwaway Moodle site and looks for data that reaches the wrong person.

## About this project

I work full time as an engineer, and this is a hobby. I am not a world-renowned security expert. I add the checks that
I use day to day on my own plugins, and I correct them when they turn out to be wrong.

The tool is far from complete. It misses faults, and some of its findings are false alarms. Take it as a second pair of
eyes, not as a certificate. Corrections and examples are welcome.

## Status

Early stage, version 0.1. It works and I use it, but expect rough edges, wrong findings and changes between versions.

What works today:

- `scan` ran over 184 plugins that are part of Moodle and about 2,380 public plugins of other people. One of them made it
  crash, which is corrected.
- `prove` finds all planted faults of the [demo plugin](tests/fixtures/local_ppdemo) on real Moodle sites from 4.5 to 5.3,
  and says nothing about its correct pages. The same goes for `guards`.
- Data for Moodle 4.5 to 5.3. A weekly job looks for new versions.

What is still weak:

- False alarms. I measure them with plugins taken at random from the plugin directory that I have not used for writing the
  rules, and read every traced finding of medium or higher severity. In the last three groups of recent plugins 31 of 83,
  22 of 81 and 4 of 27 were wrong. In a group of older plugins, last released from 2019 to 2021, I found none wrong among
  45, but nearly half of these came from one plugin. I correct the causes after each group. My goal is less than one in
  ten, and for recent plugins it is not reached yet. These are small samples, judged by me and not by the authors of the
  plugins. So read a finding before you act on it, and please do not send it to an author unread.
- Suspected findings are wrong more often: 12 of 30 that I drew at random. Most of these were about separate groups. That
  rule is narrower now, but I have not measured it again.
- It misses faults. I took away a check or an escaping call at 50 random places in other plugins, and `scan` noticed 23 of
  them. In some of the other places something else still protected the page, but not in all. It is good at missing
  capabilities and weak at missing escaping.
- `prove` has to guess data that fits the plugin. Pages with complicated data often stay closed without a
  `pluginproof.php`.

## Why

A login check and a capability check do not answer whose data a page returns, whether a record belongs to the course
that was checked, or whether a grade is already visible. These were the faults I kept finding in my own plugins, and no
coding style check looks for them.

## What it does

| Command | What you get |
|---|---|
| `scan` | Faults in the code: missing and double escaping from PHP through Mustache to JavaScript, queries, logins, capabilities, session keys, rows of other courses, separate groups, hidden grades, privacy provider, backup, secrets, libraries, and functions that Moodle removed |
| `table` | Every page, web service, task and download with its access checks |
| `prove` | The plugin on a throwaway site: each page is opened as eight different people, then backup, export and deletion are tried |
| `guards` | Checks that no PHPUnit test looks after, found by taking them away one at a time |
| `diff` | What changed between two releases: entry points, capabilities, personal data, outside addresses |
| `baseline` | A file with the findings of today, so that only new ones are reported |
| `make-rule` | A rule of your own from a finding, to look for the same fault in other plugins |

Each finding says how sure the tool is:

- **proven**: it happened on the test site
- **traced**: every step from the source to the output is known
- **suspected**: something had to be assumed, so have a look

## Installation

PHP 8.2 or later. Docker only for `prove` and `guards`. Git is needed for `prove`, `guards` and new Moodle versions.

```bash
composer global require nexterday/moodle-pluginproof
```

Or download `pluginproof.phar` from the releases.

## Use

```bash
pluginproof scan path/to/plugin
```

```
MEDIUM  any.php:5  [foreign-row, traced]
  The parameter "noteid" chooses any row of local_ppdemo_note, and nothing else is checked.
    Started by any.php (any.php:1)
  Add the course, activity or person to the conditions of the query.
```

`pluginproof help` lists all options. The exit code is 0 without findings, 1 with findings, and 2 when the check itself
failed.

More about [the throwaway site](docs/test-site.md) and [rules of your own](docs/own-rules.md).

### Accepted findings

A finding that is wrong or accepted goes into `.pluginproof.yml` in the plugin. A reason is required:

```yaml
suppress:
  - rule: missing-login
    file: calendar.php
    reason: The page checks a token from the address instead of a login.
    until: 2027-06-30
```

### GitHub Actions

```yaml
- uses: actions/checkout@v7
- uses: shivammathur/setup-php@v2
  with:
    php-version: '8.3'
- uses: nexterday/moodle-pluginproof@v0.1.0
  with:
    fail-on: medium
```

It works with read-only rights, so also for pull requests from forks. These cannot accept their own findings: the file
of the target branch counts. The action does not run the code of the plugin.

## What it does not do

- It does not replace `moodle-plugin-ci`, which covers coding style and tests, or a review by a person.
- It does not follow values through every dynamic call, and it does not know themes and overridden renderers.
- `prove` sends no requests that change something. It opens pages in a browser, but it does not click through them.
- The report lists what was not checked. A report without findings does not mean that a plugin is secure.

Your code stays on your computer. Only `--online` asks osv.dev for known faults of libraries, and sends their names and
versions.

## Quality

| What | How much (version 0.1.0) |
|---|---|
| Unit tests | 68 tests with 423 checks, PHP 8.4 |
| Tests on a real site | 2 (`prove` and `guards`), Moodle 4.5, 5.0, 5.1, 5.2 and 5.3 with PostgreSQL, 4.5 and 5.3 with MariaDB |
| Static analysis | PHPStan level 8, PSR-12 |
| Trial on other code | 184 plugins of Moodle 5.3, about 2,380 public plugins |
| Wrong traced findings (medium or higher) | 4 of 27 in 175 recent plugins, 0 of 45 in 102 older ones |
| Wrong suspected findings (medium or higher) | 12 of 30, before the last correction |
| Planted faults that `scan` finds | 23 of 50 |

Not tested: Windows, and other databases than PostgreSQL and MariaDB. Not every version ran again after the last small
corrections. These numbers do not replace a trial with your own plugin. The [test plan](docs/TEST_PLAN.md) says how to
repeat the tests.

## Licence

GNU GPL v3 or later. See [LICENSE](LICENSE). It comes without any warranty.

Copyright 2026 Nexterday (https://github.com/nexterday)
