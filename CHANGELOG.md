# Changelog

## 0.1.0 - 2026-12-26

- Table of all entry points of a plugin with their access checks (`pluginproof table`)
- Search for missing and double escaping from PHP through templates to scripts, and for request texts in queries
  (`pluginproof scan`)
- Rules for logins, capabilities, session keys, rows of other courses, groups, hidden grades, web services, tasks and
  redirects
- Data of Moodle 4.5 to 5.3 for deprecated and removed functions, capabilities and templates, with a weekly job that
  looks for new versions
- Rules for the privacy provider, backup and restore, dangerous functions, secrets and missing texts
- Baseline, accepted findings with a reason in `.pluginproof.yml`, output as JSON, SARIF and GitHub annotations
- GitHub Action
- `diff` compares access rules, personal data and outside addresses of two releases
- `prove` runs a plugin on a throwaway site in Docker, opens everything as eight people, and tries backup, export and
  deletion
- `guards` takes away one check at a time and runs the tests of the plugin
- Rules of your own in YAML, and `make-rule` to start one from a finding
- Rule for secrets that are written to logs, badge file for shields.io, phar
- Fewer false alarms for code that supports several versions of Moodle and for pages that are public on purpose
- What a request sends to a page that demands the session key is only suspected, because no stranger can send it
- A missing session key check is one finding, with all changes that it leaves open
- Bounded memory for very large plugins, and files outside of the plugin are not read
- `prove` opens pages in a browser, runs the tasks of the plugin, and searches its mails and notifications
- `prove` and `guards` work with Moodle 4.5 to 5.3, and with MariaDB (`--database=mariadb`)
- Copied renderer methods that lack a check of the current Moodle
- Answers of students in question types and behaviours, pages that change something as soon as they are opened, and actions
  after a question such as `if (!$confirm)`
- A capability is also missed when the change only notes its author, and always when settings of the site are changed
- The rule for separate groups looks at lists of a course or an activity only
- The action takes the baseline of a pull request from the target branch, like the accepted findings
