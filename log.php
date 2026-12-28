<?php
declare(strict_types=1);

$config = require __DIR__ . '/config.php';

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
    exit;
}

// Optional host check against Origin/Referer when present.
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $originHost = strtolower((string) parse_url($origin, PHP_URL_HOST));
    $serverHost = strtolower((string) preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
    $allowedHosts = array_map('strtolower', $config['allowed_hosts']);
    if ($originHost !== '' && $serverHost !== '' && $originHost !== $serverHost && !in_array($originHost, $allowedHosts, true)) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Forbidden origin']);
        exit;
    }
}

$raw = file_get_contents('php://input');
if ($raw === false || strlen($raw) === 0 || strlen($raw) > 16384) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid payload size']);
    exit;
}

$data = json_decode($raw, true);
if (!is_array($data)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid JSON']);
    exit;
}

function clean_str($val, int $maxLen): string {
    if (!is_string($val)) {
        return '';
    }
    $val = trim(preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/', ' ', $val) ?? '');
    if (function_exists('mb_substr')) {
        return mb_substr($val, 0, $maxLen, 'UTF-8');
    }
    return substr($val, 0, $maxLen);
}

function format_ip(string $ip, string $mode): string {
    if ($mode === 'none' || $ip === '') {
        return '';
    }
    if ($mode === 'full') {
        return $ip;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $parts = explode('.', $ip);
        $parts[3] = 'xxx';
        return implode('.', $parts);
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $parts = explode(':', $ip);
        $keep = array_slice($parts, 0, 3);
        return implode(':', $keep) . ':xxxx::';
    }
    return '';
}

$allowedActions = ['print', 'copy_json', 'custom_add', 'page_open'];
$action = clean_str($data['action'] ?? 'print', 24);
if (!in_array($action, $allowedActions, true)) {
    $action = 'print';
}

$lang = ($data['subject_lang'] ?? 'si') === 'en' ? 'en' : 'si';

$subjects = [];
if (isset($data['subjects']) && is_array($data['subjects'])) {
    foreach (array_slice($data['subjects'], 0, 60) as $s) {
        if (!is_array($s)) {
            continue;
        }
        $label = clean_str($s['label'] ?? '', 120);
        if ($label === '') {
            continue;
        }
        $qty = isset($s['qty']) ? (int) $s['qty'] : 1;
        $qty = max(1, min(20, $qty));
        $subjects[] = ['label' => $label, 'qty' => $qty];
    }
}

$totalLabels = isset($data['total_labels']) ? (int) $data['total_labels'] : 0;
$totalLabels = max(0, min(500, $totalLabels));

$entry = [
    'ts' => date('c'),
    'action' => $action,
    'client_id' => preg_replace('/[^a-zA-Z0-9_-]/', '', clean_str($data['client_id'] ?? '', 40)),
    'student_name' => clean_str($data['student_name'] ?? '', 150),
    'grade' => clean_str($data['grade'] ?? '', 80),
    'section' => clean_str($data['section'] ?? '', 10),
    'school' => clean_str($data['school'] ?? '', 200),
    'subject_lang' => $lang,
    'total_labels' => $totalLabels,
    'subjects' => $subjects,
    'ip' => format_ip((string) ($_SERVER['REMOTE_ADDR'] ?? ''), (string) $config['ip_mode']),
    'ua' => clean_str((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 250),
];

$logDir = (string) $config['log_dir'];
$logFile = (string) $config['log_file'];
$guard = (string) $config['log_guard'];

if (!is_dir($logDir)) {
    @mkdir($logDir, 0755, true);
}

$htaccessPath = $logDir . '/.htaccess';
if (!file_exists($htaccessPath)) {
    $htaccess = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";
    @file_put_contents($htaccessPath, $htaccess, LOCK_EX);
}

if (file_exists($logFile) && filesize($logFile) >= (int) $config['max_log_bytes']) {
    http_response_code(507);
    echo json_encode(['ok' => false, 'error' => 'Log file full']);
    exit;
}

if (!file_exists($logFile) || filesize($logFile) === 0) {
    if (@file_put_contents($logFile, $guard, LOCK_EX) === false) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Cannot initialize log file']);
        exit;
    }
}

$line = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
if ($line === false || @file_put_contents($logFile, $line . "\n", FILE_APPEND | LOCK_EX) === false) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'Failed to write log']);
    exit;
}

echo json_encode(['ok' => true]);
