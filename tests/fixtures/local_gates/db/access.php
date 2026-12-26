<?php
$read = ['captype' => 'read', 'contextlevel' => CONTEXT_COURSE, 'archetypes' => []];
$capabilities = [
    'local/gates:view' => ['captype' => 'read', 'contextlevel' => CONTEXT_COURSE, 'archetypes' => []],
    'local/gates:manage' => ['captype' => 'write', 'contextlevel' => CONTEXT_COURSE, 'archetypes' => []], // BAD capability-risk
    'local/gates:edit' => ['captype' => 'write', 'riskbitmask' => RISK_XSS, 'contextlevel' => CONTEXT_COURSE],
    'local/gates:shared' => $read,
];
