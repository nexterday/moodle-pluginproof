<?php
function local_records_tools(string $given, string $file) {
    cron_run(); // BAD removed-core
    if (function_exists('cron_run_adhoc_tasks')) {
        cron_run_adhoc_tasks();
    }
    get_core_subsystems(); // BAD deprecated-core
    external_util::format_text($given, FORMAT_HTML, 1); // BAD deprecated-core
    unserialize($given); // BAD unserialize
    unserialize($given, ['allowed_classes' => false]);
    exec("convert $file"); // BAD shell-command
    proc_open(['convert', $file], [], $pipes);
    curl_init('https://example.org'); // BAD raw-curl
    has_capability('moodle/course:view', context_system::instance());
    has_capability('moodle/course:vew', context_system::instance()); // BAD unknown-capability
    return 'ghp_abcdefghijklmnopqrstuvwxyz0123456789'; // BAD secret-in-code
}
