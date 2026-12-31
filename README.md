# PluginProof

A tool that looks for security faults in Moodle plugins.

A plugin adds functions to Moodle, and a fault in it can show data to the wrong person. A student might open the notes of another
student, or see a grade before it is released. PluginProof searches the code of a plugin for such faults. If you like, it also runs the
plugin on a test site that is deleted afterwards. It is made for people who write plugins or decide which ones to install.

I work full time as an engineer, and this is a hobby. I am not a world-renowned security expert. The tool is at an
early stage (version 0.1): it misses faults, and some of its findings are wrong. Take it as a second pair of eyes, not as a certificate.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/figure-1-dark.svg"><img src="docs/images/figure-1-light.svg" width="100%" alt="Figure 1. Two separate passes lead to a finding. Reading the code asks whether a check is missing. Running the plugin asks whether the wrong person sees data. If the answer is no, the case is dismissed. If it is yes, it becomes a finding, and a person reads it and decides."></picture>

*Figure 1. The two passes are separate commands. A dismissed case is not proof that the code is safe.*

## Method

| Command | What it does |
|:--|:--|
| `scan` | Reads the code and lists possible faults |
| `prove` | Runs the plugin and opens its pages as eight different people |
| `guards` | Removes one check at a time to see whether a test notices |
| `table` | Lists every page with its access checks |
| `diff` | Compares the access rules of two releases |

Each finding says how sure the tool is. *Proven* means that it happened on the test site. *Traced* means that every step in the code
is known. *Suspected* means that something was assumed.

The rules are fixed. Your code stays on your computer; only the option `--online` sends names and versions of libraries to osv.dev.

## Evidence

Version 0.1.0 was tried on 184 plugins of Moodle and about 2,380 public plugins. Findings of medium or higher severity were read by me,
not by the authors of the plugins. The samples are small.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/table-results-dark.svg"><img src="docs/images/table-results-light.svg" width="100%" alt="Wrong traced findings, last three groups of recent plugins: 31 of 83, 22 of 81, 4 of 27. Wrong traced findings, older plugins: 0 of 45. Wrong suspected findings: 12 of 30, before the last correction. Planted faults that scan found: 23 of 50."></picture>

My goal is less than one wrong finding in ten. For recent plugins it is not reached yet. Please read a finding before you send it to an
author.

Not tested: Windows, and other databases than PostgreSQL and MariaDB. The [test plan](docs/TEST_PLAN.md) says how to repeat the trials.

## Limits

- It does not replace `moodle-plugin-ci` or a review by a person.
- It is good at missing permissions and weak at missing escaping, that is, text shown without being made harmless.
- `prove` opens pages but does not click through them, and sends nothing that changes data.
- A report without findings does not mean that a plugin is secure.

## Operation

```bash
composer global require nexterday/moodle-pluginproof
pluginproof scan path/to/plugin
```

PHP 8.2 or later is required. `prove` and `guards` also need Docker and Git. A single file, `pluginproof.phar`, is attached to the
[releases](https://github.com/nexterday/moodle-pluginproof/releases).

Further reading: [reference, accepted findings and GitHub Action](docs/reference.md), [the test site](docs/test-site.md),
[rules of your own](docs/own-rules.md), [changes](CHANGELOG.md), [contributing](CONTRIBUTING.md), [security policy](SECURITY.md).

## Colophon

| Checks on `main` | Current release | Moodle data | Licence |
|:--|:--|:--|:--|
| [![Result of the latest checks](https://img.shields.io/github/actions/workflow/status/nexterday/moodle-pluginproof/ci.yml?branch=main&style=flat-square&label=&color=57534c)](https://github.com/nexterday/moodle-pluginproof/actions/workflows/ci.yml) | [![Latest release](https://img.shields.io/github/v/release/nexterday/moodle-pluginproof?include_prereleases&style=flat-square&label=&color=57534c)](https://github.com/nexterday/moodle-pluginproof/releases) | 4.5 to 5.3 | [GNU GPL v3 or later](LICENSE) |

Copyright 2026 [Nexterday](https://github.com/nexterday). Provided without warranty. Use at your own risk.
