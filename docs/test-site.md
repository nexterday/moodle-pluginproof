# The throwaway site

```bash
git clone --depth 1 --branch MOODLE_503_STABLE https://github.com/moodle/moodle.git
pluginproof prove path/to/plugin --moodle=moodle
pluginproof guards path/to/plugin --moodle=moodle
```

Both commands need Docker and run the code of the plugin. They do that in containers that are made for one run:

- no folder of your computer is visible inside, all files are copied
- the network of the containers has no way out
- the only passwords are random and belong to this run
- the scripts refuse a site without the number of the run, so they cannot fill or change a real site
- everything is removed at the end, also after Ctrl+C

The first run downloads the images, the libraries of Moodle and an empty site, and keeps the last two in
`~/.cache/pluginproof`. Later runs need one to three minutes for most plugins.

The site uses PostgreSQL. `--database=mariadb` takes MariaDB instead, which is worth a try for plugins with queries of
their own.

## prove

The site gets two courses, separate groups and these people: a visitor, somebody without a course, three students, two
teachers, a manager and an administrator. Every text field of the plugin gets a marker of its own. Then each page, web
service that only reads, and file is opened as each person. A marker that reaches the wrong person is a finding, and the
report lists the addresses.

Data of somebody else is `proven` when no plugin has a good reason to show it, for example to a person without an
account. Students often see each other on purpose, as in a forum, so this is only `suspected`.

The pages also open in a browser in the same closed network. Markup that comes alive there is `proven`, also when a script
of the plugin adds it later. When the browser cannot start, or with `--no-browser`, only the responses are searched.

Scheduled and queued tasks of the plugin run once. Their mails and notifications are searched for markers of other people.
No mail leaves the container, each one becomes a file.

Afterwards the course is copied with a backup, and the data of one person is exported and deleted, to see what is
missing, points to the old course or stays behind.

Requests that change something are not sent. Pages that refuse every request are listed, because nothing is known about
them. This often means that the guessed data does not fit. Put a file `pluginproof.php` into the plugin to help:

```php
<?php
defined('MOODLE_INTERNAL') || die();

// $seed is there already.
$course = $seed->ids['course'][0];
$student = $seed->users['student'];
$text = $seed->marker('local_example_entry.body', 'personal', 'student');
$seed->ids['entry'] = [\local_example\entry::create($course, $student->id, $text)->id];
```

`marker()` takes the place, the kind (`personal`, `hidden`, `hiddengrade`, `secret`, `course`) and the owner (`student`,
`peer` or `stranger`). `$seed->ids['entry']` is used for parameters such as `entryid`. Leave the file out of your release.

## guards

Takes away one check at a time, such as `require_capability()`, `require_sesskey()` or a comparison with `$USER->id`, and
runs the PHPUnit tests of the plugin. When they still pass, nobody would notice if this check got lost.

At most 25 checks are tried, spread over the plugin. `--limit=100` tries more and takes longer.

Such a finding does not mean that the plugin has a hole. It means that a test is missing.
