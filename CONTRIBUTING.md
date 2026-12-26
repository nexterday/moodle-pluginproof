# Contributing

This is a spare-time project, so an answer can take a while.

The most useful contribution is a small example: a few lines of plugin code with a fault that the scanner misses, or
correct code that it complains about. Please do not post faults of other people's plugins that are not fixed yet. Tell
their maintainers first.

## Working on the code

```bash
composer install
vendor/bin/phpunit
vendor/bin/phpstan analyse
vendor/bin/phpcs
```

The tests on a real site need Docker and a git checkout of Moodle:

```bash
PLUGINPROOF_MOODLE=/path/to/moodle vendor/bin/phpunit --group site
```

`PLUGINPROOF_DATABASE=mariadb` takes another database. The [test plan](docs/TEST_PLAN.md) lists what to try by hand.

- Every rule needs code in `tests/fixtures` with the fault and code without it. Lines with a fault end with a comment
  `BAD` and the name of the rule, and the scanner has to find exactly these.
- Better silent than wrong: when a rule cannot be sure, the finding is `suspected`.
- The report has to say what was not checked.
- Rules are fixed. The same code always gives the same result.
