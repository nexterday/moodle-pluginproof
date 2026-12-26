# PluginProof

A security scanner for Moodle plugins.

**Status:** in development. There is no usable version yet; this page describes the plan.

## About this project

I work full time as an engineer, and this is a hobby. I am not a world-renowned security expert. I add the checks that
I use day to day on my own plugins, and I correct them when they turn out to be wrong.

The tool is far from complete. It misses faults, and some of its findings will be false alarms. Take it as a second
pair of eyes, not as a certificate. Corrections and examples are welcome.

## Purpose

A login check and a capability check do not answer whose data a page returns, whether a record belongs to the
course that was checked, or whether a grade is already visible. PluginProof looks for these faults in two ways:

- **Reading the code.** It lists every page, web service, task and download of a plugin with its access checks, and
  follows values from PHP through Mustache templates to JavaScript to find missing or double escaping.
- **Running the plugin.** On a throwaway Moodle site with marked test data, it opens each page as each role. A marker
  that reaches the wrong person is a proven leak.

## Principles

- Fixed rules: the same code gives the same result.
- The code of the plugin stays on your computer or your build server.
- Each finding shows its evidence.
- The report says what was not checked. A report without findings does not mean that a plugin is secure.

It does not replace `moodle-plugin-ci`, which covers coding style and tests, or a review by a person.

## Planned requirements

- PHP 8.2 or later
- Plugins for Moodle 4.5 to 5.3
- A container engine, only for running the plugin

## Licence

GNU GPL v3 or later. See [LICENSE](LICENSE).

Copyright 2026 Nexterday (https://github.com/nexterday)
