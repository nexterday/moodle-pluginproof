<?php
function local_sample_pluginfile($course, $cm, $context, $filearea, $args, $forcedownload, $options = []) {
    send_stored_file($file);
}
function local_sample_output_fragment_list($args) {
    return '';
}
