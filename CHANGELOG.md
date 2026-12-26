# Changelog

## Unreleased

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
