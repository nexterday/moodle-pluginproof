<?php
$settings->add(new admin_setting_configtext('local_records/apikey', 'Key', '', '')); // BAD visible-secret
$settings->add(new admin_setting_configpasswordunmask('local_records/password', 'Password', '', ''));
