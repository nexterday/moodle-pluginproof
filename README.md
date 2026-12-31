# PluginProof

Looks for security faults in Moodle plugins, for example a page that shows the notes of one student to another.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.svg"><img src="docs/images/overview-light.svg" width="100%" alt="Two ways to look at a plugin. You try it yourself: the page with your own note opens and everything looks fine. PluginProof reads the code: in line 5 of the file any.php, any note can be chosen, not only your own. It says that the owner has to be compared."></picture>

It is made for people who write plugins or decide which ones to install. It reads the code and names the line. If you like, it also runs
the plugin on a test site that is deleted afterwards.

```bash
composer global require nexterday/moodle-pluginproof
pluginproof scan path/to/plugin
```

I work full time as an engineer, and this is a hobby. I am not a world-renowned security expert. The tool is at an
early stage (version 0.1): it misses faults, and some of its findings are wrong. Take it as a second pair of eyes, not as a certificate.

## What happens when ...

Five cases, always drawn as a sheet: a file, a report or the test site. Names and numbers are examples.

### ... a page checks the login, but not the owner?

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/scene-scan-dark.svg"><img src="docs/images/scene-scan-light.svg" width="100%" alt="Three steps. A page asks for a login and then reads any note by its number. The scan marks line 5 as a finding, medium and traced. After the repair the line also compares the user, and the finding is gone."></picture>

**You:** read the line and repair it. `pluginproof scan` runs no code of the plugin.

### ... you want to see whether it really happens?

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/scene-prove-dark.svg"><img src="docs/images/scene-prove-light.svg" width="100%" alt="Three steps. A test site gets a note that belongs to a student and holds a marker. Eight different people open every page. One of them, a user who is in no course, can read the note. The finding is proven, and the site is deleted."></picture>

**You:** start `pluginproof prove` and wait. It needs Docker. More: [the test site](docs/test-site.md#prove).

### ... the tool is wrong?

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/scene-wrong-dark.svg"><img src="docs/images/scene-wrong-light.svg" width="100%" alt="Three steps. The scan says that the page calendar.php has no login check. You read the page: it checks a token instead, so the finding is wrong. You write the rule, the file, the reason and a date into the file .pluginproof.yml. The next scan counts no finding and lists one as suppressed."></picture>

**You:** decide. Every finding needs a person who reads it. More: [accepted findings](docs/reference.md#accepted-findings).

### ... somebody removes a check later?

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/scene-guards-dark.svg"><img src="docs/images/scene-guards-light.svg" width="100%" alt="Three steps. The command guards takes one check out of a copy of the plugin. The tests of the plugin run without it, and all pass. So no test looks after this check, and the report names it."></picture>

**You:** write the missing test. The finding does not mean that the plugin has a hole today. More: [`guards`](docs/test-site.md#guards).

### ... a new release of a plugin arrives?

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/scene-diff-dark.svg"><img src="docs/images/scene-diff-light.svg" width="100%" alt="Three steps. An administrator has release 2.3 of a plugin and wants to install 2.4. The command diff lists what is new: a web service without a capability check, and an outside address. The administrator asks the author before installing."></picture>

**Administrator:** runs `pluginproof diff old new`, and asks the author about everything that is not clear.

## How sure is a finding?

*Proven* means that it happened on the test site. *Traced* means that every step in the code is known. *Suspected* means that something
was assumed.

The rules are fixed. Your code stays on your computer; only the option `--online` sends names and versions of libraries to osv.dev.

## Evidence

Version 0.1.0 was tried on 184 plugins of Moodle and about 2,380 public plugins. Findings of medium or higher severity were read by me,
not by the authors of the plugins. The samples are small.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/table-results-dark.svg"><img src="docs/images/table-results-light.svg" width="100%" alt="Wrong traced findings, last three groups of recent plugins: 31 of 83, 22 of 81, 4 of 27. Wrong traced findings, older plugins: 0 of 45. Wrong suspected findings: 12 of 30, before the last correction. Planted faults that scan found: 23 of 50."></picture>

My goal is less than one wrong finding in ten. For recent plugins it is not reached yet. Please read a finding before you send it to an
author.

Not tested: Windows, and other databases than PostgreSQL and MariaDB. The [test plan](docs/TEST_PLAN.md) says how to repeat the trials.

## What it cannot do

- It does not replace `moodle-plugin-ci` or a review by a person.
- It is good at missing permissions and weak at missing escaping, that is, text shown without being made harmless.
- `prove` opens pages but does not click through them, and sends nothing that changes data.
- A report without findings does not mean that a plugin is secure.

## Set it up

1. Install PHP 8.2 or later and Composer. `prove` and `guards` also need Docker and Git.
2. Run the two commands [at the top](#pluginproof). Without Composer, take the single file `pluginproof.phar` from the
   [releases](https://github.com/nexterday/moodle-pluginproof/releases).
3. Read the findings, the proven and traced ones first.
4. To check every change on GitHub, add the [action](docs/reference.md#github-actions).

| You want to | Page |
|:--|:--|
| Know all commands and options | [Reference](docs/reference.md) |
| Run a plugin on the test site | [The test site](docs/test-site.md) |
| Look for a fault of your own in other plugins | [Rules of your own](docs/own-rules.md) |
| Repeat the trials | [Test plan](docs/TEST_PLAN.md) |

See also [changes](CHANGELOG.md), [contributing](CONTRIBUTING.md) and the [security policy](SECURITY.md).

## Colophon

| Checks on `main` | Current release | Moodle data | Licence |
|:--|:--|:--|:--|
| [![Result of the latest checks](https://img.shields.io/github/actions/workflow/status/nexterday/moodle-pluginproof/ci.yml?branch=main&style=flat-square&label=&color=57534c)](https://github.com/nexterday/moodle-pluginproof/actions/workflows/ci.yml) | [![Latest release](https://img.shields.io/github/v/release/nexterday/moodle-pluginproof?include_prereleases&style=flat-square&label=&color=57534c)](https://github.com/nexterday/moodle-pluginproof/releases) | 4.5 to 5.3 | [GNU GPL v3 or later](LICENSE) |

Copyright 2026 [Nexterday](https://github.com/nexterday). Provided without warranty. Use at your own risk.
