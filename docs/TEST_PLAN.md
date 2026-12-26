# Test plan

Tester: ______  Date: ______  Commit: ______  PHP: ______  Moodle: ______  System: ______

## Setup

- PHP 8.2 or later with `json`, `mbstring` and `tokenizer`, and Composer
- Docker with about 4 GB of memory for `prove` and `guards`
- git checkouts of Moodle, for example `MOODLE_405_STABLE` and `MOODLE_503_STABLE`

```bash
composer install
git clone --depth 1 --branch MOODLE_503_STABLE https://github.com/moodle/moodle.git ../moodle503
```

## Test data

| Plugin in `tests/fixtures` | For |
|---|---|
| `local_leaky`, `qtype_leaky` | escaping, queries, answers of students |
| `local_gates` | logins, capabilities, session keys, rows of other courses, groups, services |
| `local_records` | privacy provider, backup and restore |
| `local_ppdemo` | faults that show on a real site, and pages next to them that are correct |
| `local_sample` | entry points |

A line that ends with `BAD` and the name of a rule has to be reported. Every other line has to stay without a finding.

## Automatic tests

| What | Command | Passed when |
|---|---|---|
| Rules and output | `vendor/bin/phpunit --exclude-group site` | no failures |
| One test | `vendor/bin/phpunit --filter MarkedFaults` | no failures |
| Types | `vendor/bin/phpstan analyse` | no errors |
| Style | `vendor/bin/phpcs` | no output |
| Real site | `PLUGINPROOF_MOODLE=../moodle503 vendor/bin/phpunit --group site` | 2 tests pass, 5 to 10 minutes |
| Real site, MariaDB | the same with `PLUGINPROOF_DATABASE=mariadb` in front | 2 tests pass |

## Short round

- [ ] TP-01 `bin/pluginproof --help` lists the commands and options.
- [ ] TP-02 `bin/pluginproof scan tests/fixtures/local_ppdemo; echo $?` shows the finding `foreign-row` in `any.php` and ends with 1.
- [ ] TP-03 `bin/pluginproof table tests/fixtures/local_gates` lists `open.php` with NO in the column for the login.
- [ ] TP-04 `mkdir empty; bin/pluginproof scan empty; echo $?` says that no plugin was found and ends with 2.
- [ ] TP-05 `scan` with `--format=sarif` prints JSON that `python3 -m json.tool` accepts.

## Accepted findings

- [ ] TP-10 Write a baseline for `local_ppdemo` with `baseline --out=known.json`, then scan with `--baseline=known.json`. No
  findings, exit code 0. Add a page with `echo $_GET['x'];`: only this page is reported.
- [ ] TP-11 Put a suppression without a reason into `.pluginproof.yml`. The scan refuses the file.
- [ ] TP-12 Set `until` to yesterday. The finding is back.

## GitHub Action

- [ ] TP-20 A pull request that adds a fault: the job fails, and the line has an annotation.
- [ ] TP-21 A pull request that adds a fault and a baseline or suppression for it: the job still fails.
- [ ] TP-22 The baseline is merged into the target branch: the next pull request passes.
- [ ] TP-23 The target branch cannot be fetched: all findings are reported.

## Throwaway site

- [ ] TP-30 `prove tests/fixtures/local_ppdemo --moodle=../moodle503` reports `leak` for `any.php` and the tasks `digest` and
  `remind`, `live-markup` for `live.php` and `later.php`, and nothing for the other pages.
- [ ] TP-31 The same with `--no-browser`: `later.php` is not reported, because its markup comes from a script.
- [ ] TP-32 Press Ctrl+C while Moodle is installed. Afterwards `docker ps -a --filter label=pluginproof` and
  `docker network ls --filter label=pluginproof` are empty.
- [ ] TP-33 While `prove` runs, `docker exec <name>-web curl -m 5 https://example.org` finds no way out.
- [ ] TP-34 `guards tests/fixtures/local_ppdemo --moodle=../moodle503` names `any.php` and `classes/gate.php`.
- [ ] TP-35 Stop Docker and start `prove`. It says that Docker does not answer, with exit code 2.

## Real test

The rules are only as good as their false alarms, so this is the test that counts.

1. Draw 200 plugins at random from the plugin directory that no rule was written for.
2. Scan each one. No crash, and none takes longer than 200 seconds.
3. Read the code behind every traced finding of medium or higher severity, and behind 30 suspected ones. Note right or wrong.
4. Goal: less than one in ten traced findings is wrong.
5. For each wrong one, add the smallest piece of code that shows it to the fixtures, correct the rule, and scan the group
   again. Only the wrong findings may disappear.
6. Take away one `require_login()`, `require_capability()`, `require_sesskey()`, `s()` or a pair of braces in a template, each
   in a copy of a plugin. Count how often a new finding names the file.

| Group | Plugins | Traced, wrong | Notes |
|---|---|---|---|
| 15, recent | 212 | 31 of 83 | 23 of one cause in one plugin |
| 16, recent | 212 | 22 of 81 | 10 in one plugin |
| 17, recent | 175 | 4 of 27 | |
| 18, released 2019 to 2021 | 102 | 0 of 45 | 21 in one plugin |

Planted faults: 34 of 50 found in group 16, 23 of 50 in group 17.

## Tracing a problem

- A wrong or missing finding: cut the code down to a few lines in `tests/fixtures/local_gates` and run `--filter MarkedFaults`.
- `prove` finds nothing: look at the list of pages that refused every request. The guessed data does not fit, see
  [the throwaway site](test-site.md).
- `prove` stops: the message of Moodle is part of the error. Files in `~/.cache/pluginproof` can be deleted, they are made again.
- A report needs the command, the output, `bin/pluginproof --version`, the versions of PHP and Moodle, and the smallest
  piece of code that shows the problem.
