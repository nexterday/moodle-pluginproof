<?php
defined('MOODLE_INTERNAL') || die();
$capabilities = [
    'local/ppdemo:manage' => ['captype' => 'write', 'riskbitmask' => RISK_PERSONAL, 'contextlevel' => CONTEXT_COURSE,
        'archetypes' => ['editingteacher' => CAP_ALLOW, 'manager' => CAP_ALLOW]],
];
