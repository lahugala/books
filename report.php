<?php
declare(strict_types=1);

$config = require __DIR__ . '/config.php';

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['SERVER_PORT'] ?? '') === '443');

session_set_cookie_params([
    'httponly' => true,
    'samesite' => 'Lax',
    'secure' => $isHttps,
]);
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}
$csrf = (string) $_SESSION['csrf'];

function h($str): string {
    return htmlspecialchars((string) $str, ENT_QUOTES, 'UTF-8');
}

function csv_safe($val): string {
    $s = (string) $val;
    if ($s !== '' && strpos("=+-@\t\r", $s[0]) !== false) {
        return "'" . $s;
    }
    return $s;
}

function verify_admin_password(string $input, array $config): bool {
    $hash = (string) ($config['admin_password_hash'] ?? '');
    if ($hash !== '') {
        return password_verify($input, $hash);
    }
    $plain = (string) ($config['admin_password'] ?? '');
    return $plain !== '' && hash_equals($plain, $input);
}

$isDefaultPassword = ((string) ($config['admin_password_hash'] ?? '') === '')
    && ((string) ($config['admin_password'] ?? '') === 'CHANGE_ME_1234');
$isWeakPassword = ((string) ($config['admin_password_hash'] ?? '') === '')
    && !$isDefaultPassword
    && strlen((string) ($config['admin_password'] ?? '')) < 8;

// Simple login rate limiting (max 5 failed attempts per 10 minutes per IP hash).
$throttleFile = rtrim((string) $config['log_dir'], '/\\') . '/.login_attempts.php';
$throttleGuard = "<?php http_response_code(403); exit; ?>\n";
$clientKey = hash('sha256', (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
$maxAttempts = 5;
$lockWindow = 600;

function load_attempts(string $file): array {
    if (!file_exists($file)) {
        return [];
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines) || count($lines) < 2) {
        return [];
    }
    $decoded = json_decode($lines[1], true);
    return is_array($decoded) ? $decoded : [];
}

function save_attempts(string $file, string $guard, array $data): void {
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $encoded = json_encode($data, JSON_UNESCAPED_SLASHES);
    if ($encoded !== false) {
        @file_put_contents($file, $guard . $encoded . "\n", LOCK_EX);
    }
}

$loginError = '';
$notice = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postedCsrf = (string) ($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $postedCsrf)) {
        $loginError = 'Invalid session token. Please reload and try again.';
    } else {
        $postAction = (string) ($_POST['post_action'] ?? '');
        if ($postAction === 'login') {
            $now = time();
            $attempts = load_attempts($throttleFile);
            $record = $attempts[$clientKey] ?? ['count' => 0, 'first' => $now];
            if (($now - (int) ($record['first'] ?? $now)) > $lockWindow) {
                $record = ['count' => 0, 'first' => $now];
            }
            if ((int) ($record['count'] ?? 0) >= $maxAttempts) {
                $waitMin = max(1, (int) ceil(($lockWindow - ($now - (int) $record['first'])) / 60));
                $loginError = "Too many failed attempts. Please wait {$waitMin} minute(s) and try again.";
            } else {
                $pw = (string) ($_POST['password'] ?? '');
                if (verify_admin_password($pw, $config)) {
                    unset($attempts[$clientKey]);
                    save_attempts($throttleFile, $throttleGuard, $attempts);
                    session_regenerate_id(true);
                    $_SESSION['book_labels_admin'] = true;
                    header('Location: report.php');
                    exit;
                }
                $record['count'] = ((int) ($record['count'] ?? 0)) + 1;
                if ($record['count'] === 1) {
                    $record['first'] = $now;
                }
                $attempts[$clientKey] = $record;
                save_attempts($throttleFile, $throttleGuard, $attempts);
                usleep(400000);
                $remaining = max(0, $maxAttempts - $record['count']);
                $loginError = $remaining > 0
                    ? "Incorrect password. ({$remaining} attempt(s) left)"
                    : 'Too many failed attempts. Locked for 10 minutes.';
            }
        } elseif ($postAction === 'logout') {
            $_SESSION = [];
            session_destroy();
            header('Location: report.php');
            exit;
        } elseif ($postAction === 'clear_log' && !empty($_SESSION['book_labels_admin'])) {
            $logDir = (string) $config['log_dir'];
            $logFile = (string) $config['log_file'];
            $guard = (string) $config['log_guard'];
            if (!is_dir($logDir)) {
                @mkdir($logDir, 0755, true);
            }
            @file_put_contents($logFile, $guard, LOCK_EX);
            $notice = 'Log cleared.';
        }
    }
}

$isAuthed = !empty($_SESSION['book_labels_admin']);

if (!$isAuthed):
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Book Labels - Log Report Login</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+Sinhala:wght@400;600;700&display=swap" rel="stylesheet">
<style>
  body {
    font-family: "Noto Sans Sinhala", "Iskoola Pota", Arial, sans-serif;
    background: #f1f5f9;
    color: #0f172a;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    margin: 0;
    padding: 16px;
  }
  .card {
    width: 100%;
    max-width: 360px;
    background: #fff;
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    padding: 24px;
    box-shadow: 0 4px 16px rgba(15,23,42,0.08);
  }
  h1 {
    font-size: 20px;
    margin: 0 0 6px;
  }
  p.sub {
    font-size: 13px;
    color: #475569;
    margin: 0 0 18px;
  }
  label {
    display: block;
    font-size: 13px;
    font-weight: 700;
    margin-bottom: 6px;
  }
  input[type="password"] {
    width: 100%;
    box-sizing: border-box;
    padding: 10px 12px;
    border: 1px solid #94a3b8;
    border-radius: 6px;
    font-size: 14px;
    margin-bottom: 14px;
  }
  button {
    width: 100%;
    padding: 10px;
    border: none;
    border-radius: 6px;
    background: #0f766e;
    color: #fff;
    font-size: 14px;
    font-weight: 700;
    cursor: pointer;
  }
  button:hover { background: #115e59; }
  .err {
    background: #fee2e2;
    color: #991b1b;
    padding: 8px 10px;
    border-radius: 6px;
    font-size: 13px;
    margin-bottom: 12px;
  }
</style>
</head>
<body>
  <form class="card" method="post" action="report.php">
    <h1>Usage Log Report</h1>
    <p class="sub">Book Labels Admin Access</p>
    <?php if ($loginError !== ''): ?>
      <div class="err"><?= h($loginError) ?></div>
    <?php endif; ?>
    <input type="hidden" name="csrf" value="<?= h($csrf) ?>">
    <input type="hidden" name="post_action" value="login">
    <label for="pw">Admin Password</label>
    <input type="password" id="pw" name="password" required autofocus>
    <button type="submit">Sign In</button>
  </form>
</body>
</html>
<?php
exit;
endif;

// Load log entries from JSON Lines file.
$logFile = (string) $config['log_file'];
$entries = [];
if (file_exists($logFile)) {
    $lines = @file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (is_array($lines)) {
        foreach ($lines as $idx => $line) {
            if ($idx === 0 && strpos($line, '<?php') === 0) {
                continue;
            }
            $row = json_decode($line, true);
            if (is_array($row)) {
                $entries[] = $row;
            }
        }
    }
}

// Newest first.
$entries = array_reverse($entries);

// Filters
$q = trim((string) ($_GET['q'] ?? ''));
$fAction = trim((string) ($_GET['action'] ?? 'ALL'));
$fLang = trim((string) ($_GET['lang'] ?? 'ALL'));
$fFrom = trim((string) ($_GET['from'] ?? ''));
$fTo = trim((string) ($_GET['to'] ?? ''));

$filtered = array_values(array_filter($entries, static function (array $e) use ($q, $fAction, $fLang, $fFrom, $fTo): bool {
    if ($fAction !== 'ALL' && ($e['action'] ?? '') !== $fAction) {
        return false;
    }
    if ($fLang !== 'ALL' && ($e['subject_lang'] ?? '') !== $fLang) {
        return false;
    }
    $datePart = substr((string) ($e['ts'] ?? ''), 0, 10);
    if ($fFrom !== '' && $datePart < $fFrom) {
        return false;
    }
    if ($fTo !== '' && $datePart > $fTo) {
        return false;
    }
    if ($q !== '') {
        $subjText = '';
        foreach (($e['subjects'] ?? []) as $s) {
            if (is_array($s)) {
                $subjText .= ' ' . ($s['label'] ?? '');
            }
        }
        $haystack = implode(' ', [
            $e['student_name'] ?? '',
            $e['grade'] ?? '',
            $e['section'] ?? '',
            $e['school'] ?? '',
            $e['client_id'] ?? '',
            $e['ip'] ?? '',
            $subjText,
        ]);
        if (function_exists('mb_stripos')) {
            if (mb_stripos($haystack, $q, 0, 'UTF-8') === false) {
                return false;
            }
        } elseif (stripos($haystack, $q) === false) {
            return false;
        }
    }
    return true;
}));

// Export handlers
$export = (string) ($_GET['export'] ?? '');
if ($export === 'json') {
    header('Content-Type: application/json; charset=UTF-8');
    header('Content-Disposition: attachment; filename="book_labels_log_' . date('Ymd_His') . '.json"');
    echo json_encode($filtered, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
if ($export === 'csv') {
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="book_labels_log_' . date('Ymd_His') . '.csv"');
    $out = fopen('php://output', 'w');
    // UTF-8 BOM for proper Sinhala rendering in Excel.
    fwrite($out, "\xEF\xBB\xBF");
    fputcsv($out, ['Timestamp', 'Action', 'User ID', 'Student Name', 'Grade', 'Section', 'School', 'Language', 'Total Labels', 'Subjects', 'IP', 'User Agent']);
    foreach ($filtered as $e) {
        $subjParts = [];
        foreach (($e['subjects'] ?? []) as $s) {
            if (is_array($s)) {
                $subjParts[] = ($s['label'] ?? '') . ' x' . (int) ($s['qty'] ?? 1);
            }
        }
        fputcsv($out, [
            csv_safe($e['ts'] ?? ''),
            csv_safe($e['action'] ?? ''),
            csv_safe($e['client_id'] ?? ''),
            csv_safe($e['student_name'] ?? ''),
            csv_safe($e['grade'] ?? ''),
            csv_safe($e['section'] ?? ''),
            csv_safe($e['school'] ?? ''),
            csv_safe($e['subject_lang'] ?? ''),
            (int) ($e['total_labels'] ?? 0),
            csv_safe(implode(', ', $subjParts)),
            csv_safe($e['ip'] ?? ''),
            csv_safe($e['ua'] ?? ''),
        ]);
    }
    fclose($out);
    exit;
}

// Summary stats
$totalEvents = count($filtered);
$totalPrints = 0;
$totalLabelsPrinted = 0;
$uniqueUsers = [];
foreach ($filtered as $e) {
    $cid = (string) ($e['client_id'] ?? '');
    if ($cid !== '') {
        $uniqueUsers[$cid] = true;
    }
    if (($e['action'] ?? '') === 'print') {
        $totalPrints++;
        $totalLabelsPrinted += (int) ($e['total_labels'] ?? 0);
    }
}

$exportQuery = http_build_query([
    'q' => $q,
    'action' => $fAction,
    'lang' => $fLang,
    'from' => $fFrom,
    'to' => $fTo,
]);
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Book Labels - Usage Log Report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+Sinhala:wght@400;600;700&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
<style>
  body {
    font-family: "Noto Sans Sinhala", "Iskoola Pota", Arial, sans-serif;
    margin: 0;
    padding: 16px;
    background: #f1f5f9;
    color: #0f172a;
  }
  .wrap {
    max-width: 1280px;
    margin: 0 auto;
  }
  .topbar {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 14px;
  }
  .topbar h1 {
    margin: 0;
    font-size: 22px;
  }
  .topbar-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 36px;
    padding: 0 13px;
    border: none;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 700;
    font-family: inherit;
    text-decoration: none;
    cursor: pointer;
    white-space: nowrap;
  }
  .btn-primary { background: #0f766e; color: #fff; }
  .btn-primary:hover { background: #115e59; }
  .btn-blue { background: #1d4ed8; color: #fff; }
  .btn-blue:hover { background: #1e40af; }
  .btn-soft { background: #fff; color: #0f172a; border: 1px solid #cbd5e1; }
  .btn-soft:hover { background: #e2e8f0; }
  .btn-danger { background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; }
  .btn-danger:hover { background: #fecaca; }
  .warn {
    background: #fef3c7;
    border: 1px solid #f59e0b;
    color: #92400e;
    padding: 10px 14px;
    border-radius: 8px;
    font-size: 13px;
    margin-bottom: 14px;
  }
  .ok {
    background: #dcfce7;
    border: 1px solid #22c55e;
    color: #166534;
    padding: 10px 14px;
    border-radius: 8px;
    font-size: 13px;
    margin-bottom: 14px;
  }
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 10px;
    margin-bottom: 14px;
  }
  .stat {
    background: #fff;
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    padding: 14px 16px;
  }
  .stat .label {
    font-size: 12px;
    color: #64748b;
    font-weight: 700;
    margin-bottom: 4px;
  }
  .stat .value {
    font-size: 26px;
    font-weight: 700;
    color: #0f172a;
  }
  .filters {
    background: #fff;
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    padding: 12px;
    display: grid;
    grid-template-columns: 2fr 1fr 0.8fr 1fr 1fr auto auto;
    gap: 8px;
    align-items: end;
    margin-bottom: 14px;
  }
  .fg label {
    display: block;
    font-size: 11.5px;
    font-weight: 700;
    color: #475569;
    margin-bottom: 4px;
  }
  .fg input, .fg select {
    width: 100%;
    box-sizing: border-box;
    height: 36px;
    padding: 0 10px;
    border: 1px solid #94a3b8;
    border-radius: 6px;
    font-size: 13px;
    font-family: inherit;
    background: #fff;
  }
  .table-card {
    background: #fff;
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th, td {
    padding: 9px 11px;
    border-bottom: 1px solid #e2e8f0;
    text-align: left;
    vertical-align: top;
  }
  th {
    background: #f8fafc;
    color: #334155;
    font-size: 12px;
    white-space: nowrap;
  }
  tr:last-child td { border-bottom: none; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 700;
    white-space: nowrap;
  }
  .badge-print { background: #dbeafe; color: #1e40af; }
  .badge-page_open { background: #f1f5f9; color: #334155; }
  .badge-copy_json { background: #f3e8ff; color: #6b21a8; }
  .badge-custom_add { background: #ccfbf1; color: #115e59; }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    color: #475569;
  }
  .muted { color: #64748b; font-size: 11.5px; }
  .empty {
    text-align: center;
    padding: 36px;
    color: #64748b;
  }
  @media (max-width: 900px) {
    .filters { grid-template-columns: 1fr 1fr; }
  }
  @media (max-width: 640px) {
    body { padding: 10px; }
    .topbar h1 { font-size: 18px; }
    .topbar-actions {
      width: 100%;
      display: grid;
      grid-template-columns: 1fr 1fr;
    }
    .topbar-actions .btn,
    .topbar-actions form { width: 100%; }
    .topbar-actions form .btn { width: 100%; }
    .stats { grid-template-columns: 1fr 1fr; }
    .stat { padding: 12px; }
    .stat .value { font-size: 22px; }
    .filters { grid-template-columns: 1fr; }
    .fg input, .fg select {
      font-size: 16px;
      height: 40px;
    }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <h1>Book Labels — Usage Log Report</h1>
    <div class="topbar-actions">
      <a class="btn btn-soft" href="index.html">Open App</a>
      <a class="btn btn-primary" href="report.php?<?= h($exportQuery) ?>&amp;export=csv">Export CSV</a>
      <a class="btn btn-blue" href="report.php?<?= h($exportQuery) ?>&amp;export=json">Export JSON</a>
      <form method="post" action="report.php" onsubmit="return confirmClearLog(event, this);" style="margin:0;">
        <input type="hidden" name="csrf" value="<?= h($csrf) ?>">
        <input type="hidden" name="post_action" value="clear_log">
        <button type="submit" class="btn btn-danger">Clear Log</button>
      </form>
      <form method="post" action="report.php" style="margin:0;">
        <input type="hidden" name="csrf" value="<?= h($csrf) ?>">
        <input type="hidden" name="post_action" value="logout">
        <button type="submit" class="btn btn-soft">Logout</button>
      </form>
    </div>
  </div>

  <?php if ($isDefaultPassword): ?>
    <div class="warn"><strong>Security Reminder:</strong> You are still using the default password (<code>CHANGE_ME_1234</code>). Please update <code>config.php</code> before sharing this site publicly.</div>
  <?php elseif ($isWeakPassword): ?>
    <div class="warn"><strong>Security Tip:</strong> Your admin password in <code>config.php</code> is shorter than 8 characters. Consider using a longer passphrase or setting <code>admin_password_hash</code> with PHP's <code>password_hash()</code>.</div>
  <?php endif; ?>

  <?php if ($notice !== ''): ?>
    <div class="ok"><?= h($notice) ?></div>
  <?php endif; ?>

  <div class="stats">
    <div class="stat">
      <div class="label">Total Events</div>
      <div class="value"><?= $totalEvents ?></div>
    </div>
    <div class="stat">
      <div class="label">Print / PDF Clicks</div>
      <div class="value"><?= $totalPrints ?></div>
    </div>
    <div class="stat">
      <div class="label">Unique Users (Browsers)</div>
      <div class="value"><?= count($uniqueUsers) ?></div>
    </div>
    <div class="stat">
      <div class="label">Total Labels Printed</div>
      <div class="value"><?= $totalLabelsPrinted ?></div>
    </div>
  </div>

  <form class="filters" method="get" action="report.php">
    <div class="fg">
      <label for="q">Search (Name / School / Subject / Grade)</label>
      <input type="text" id="q" name="q" value="<?= h($q) ?>" placeholder="Search...">
    </div>
    <div class="fg">
      <label for="action">Action</label>
      <select id="action" name="action">
        <?php foreach (['ALL' => 'All Actions', 'print' => 'print', 'page_open' => 'page_open', 'copy_json' => 'copy_json', 'custom_add' => 'custom_add'] as $val => $lbl): ?>
          <option value="<?= h($val) ?>"<?= $fAction === $val ? ' selected' : '' ?>><?= h($lbl) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="fg">
      <label for="lang">Language</label>
      <select id="lang" name="lang">
        <option value="ALL"<?= $fLang === 'ALL' ? ' selected' : '' ?>>All</option>
        <option value="si"<?= $fLang === 'si' ? ' selected' : '' ?>>සිංහල (si)</option>
        <option value="en"<?= $fLang === 'en' ? ' selected' : '' ?>>English (en)</option>
      </select>
    </div>
    <div class="fg">
      <label for="from">From Date</label>
      <input type="date" id="from" name="from" value="<?= h($fFrom) ?>">
    </div>
    <div class="fg">
      <label for="to">To Date</label>
      <input type="date" id="to" name="to" value="<?= h($fTo) ?>">
    </div>
    <button type="submit" class="btn btn-primary">Filter</button>
    <a class="btn btn-soft" href="report.php">Reset</a>
  </form>

  <div class="table-card">
    <?php if (!count($filtered)): ?>
      <div class="empty">No log entries found.</div>
    <?php else: ?>
      <table>
        <thead>
          <tr>
            <th>Date / Time</th>
            <th>Action</th>
            <th>User ID</th>
            <th>Student Name</th>
            <th>Class</th>
            <th>School</th>
            <th>Lang</th>
            <th>Labels</th>
            <th>Subjects</th>
            <th>IP / Device</th>
          </tr>
        </thead>
        <tbody>
          <?php foreach ($filtered as $e):
            $act = (string) ($e['action'] ?? 'print');
            $tsRaw = (string) ($e['ts'] ?? '');
            $tsFmt = $tsRaw !== '' ? date('Y-m-d H:i:s', strtotime($tsRaw)) : '';
            $clsFull = trim(((string) ($e['grade'] ?? '')) . ' ' . ((string) ($e['section'] ?? '')));
            $subjList = [];
            foreach (($e['subjects'] ?? []) as $s) {
                if (is_array($s)) {
                    $subjList[] = ($s['label'] ?? '') . ' ×' . (int) ($s['qty'] ?? 1);
                }
            }
          ?>
            <tr>
              <td style="white-space:nowrap;"><?= h($tsFmt) ?></td>
              <td><span class="badge badge-<?= h($act) ?>"><?= h($act) ?></span></td>
              <td class="mono"><?= h(substr((string) ($e['client_id'] ?? ''), 0, 8)) ?></td>
              <td><?= h($e['student_name'] ?? '') ?></td>
              <td style="white-space:nowrap;"><?= h($clsFull) ?></td>
              <td><?= h($e['school'] ?? '') ?></td>
              <td><?= h(strtoupper((string) ($e['subject_lang'] ?? 'si'))) ?></td>
              <td><?= (int) ($e['total_labels'] ?? 0) ?></td>
              <td><?= h(implode(', ', $subjList)) ?></td>
              <td>
                <div class="mono"><?= h($e['ip'] ?? '') ?></div>
                <div class="muted"><?= h(substr((string) ($e['ua'] ?? ''), 0, 60)) ?></div>
              </td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    <?php endif; ?>
  </div>
</div>
<script>
  function confirmClearLog(event, form) {
    if (typeof Swal === "undefined") {
      return confirm("Clear all log entries? This cannot be undone.");
    }
    event.preventDefault();
    Swal.fire({
      title: "Clear all log entries?",
      text: "This cannot be undone.",
      icon: "warning",
      showCancelButton: true,
      confirmButtonColor: "#dc2626",
      cancelButtonColor: "#64748b",
      confirmButtonText: "Yes, clear log",
      cancelButtonText: "Cancel",
      reverseButtons: true
    }).then((result) => {
      if (result.isConfirmed) form.submit();
    });
    return false;
  }
  <?php if ($notice !== ''): ?>
  if (typeof Swal !== "undefined") {
    Swal.fire({
      toast: true,
      position: "top-end",
      icon: "success",
      title: <?= json_encode($notice) ?>,
      showConfirmButton: false,
      timer: 2200,
      timerProgressBar: true
    });
  }
  <?php endif; ?>
</script>
</body>
</html>
