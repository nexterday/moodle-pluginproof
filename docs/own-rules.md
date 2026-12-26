# Rules of your own

Found a fault by hand and want to know whether your other plugins have it too? Make a rule from the place:

```bash
pluginproof make-rule path/to/plugin --finding=view.php:42 > my-rules.yml
pluginproof scan path/to/other/plugin --rules=my-rules.yml
```

The line can come from a report or be any line with a call. The result is a start and usually too narrow, so read it
before you use it.

```yaml
rules:
  - id: my-delete-without-event
    title: Entries are deleted without an event
    severity: low
    call: '->delete_records'
    argument: 1
    contains: local_example
    unless: ['->trigger']
    in: [page, webservice]
    advice: Trigger entry_deleted after the change.
```

| Field | Meaning |
|---|---|
| `id` | New name in lower case. Names of built-in rules are taken. |
| `title` | Text of the finding. |
| `severity` | `high`, `medium` (default), `low` or `note`. |
| `call` | `name` for a function, `->name` for a method of any object, `class\\name::method` for a method of one class. |
| `argument`, `contains` | Optional. Position of an argument, counted from one, and a text in it. |
| `unless` | Optional. The rule is silent in a function that also has one of these calls. |
| `in` | Optional. Only code that is reached from these entry points: `page`, `ajax`, `webservice`, `files`, `task`, `adhoc`. |
| `advice` | Optional. What to do. |

A rule compares calls and does not follow values, so its findings are always marked as suspected. A typing error in the
file stops the scan with a message instead of being ignored.
