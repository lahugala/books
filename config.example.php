<?php
if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === basename(__FILE__)) {
    http_response_code(403);
    exit('Forbidden');
}

date_default_timezone_set('Asia/Colombo');

return [
    // Copy this file to config.php and set a strong password before uploading.
    'admin_password' => 'CHANGE_ME_1234',

    // Optional: For stronger security, put a password_hash() value here and leave admin_password empty.
    'admin_password_hash' => '',

    // Log file stored as JSON Lines behind a PHP 403 guard line.
    'log_dir' => __DIR__ . '/logs',
    'log_file' => __DIR__ . '/logs/usage_log.jsonl.php',
    'log_guard' => "<?php http_response_code(403); exit; ?>\n",

    // Maximum log file size in bytes (5 MB safeguard).
    'max_log_bytes' => 5 * 1024 * 1024,

    // IP logging mode: 'masked' (default, e.g. 203.94.12.xxx), 'full', or 'none'.
    'ip_mode' => 'masked',

    // Allowed origins (leave empty array to allow same-host automatically).
    'allowed_hosts' => [],
];
