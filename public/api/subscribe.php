<?php
declare(strict_types=1);

/**
 * Comply OS — Detailed Audit Subscription / Early Access Endpoint
 * Accepts POST JSON { "email": "...", "targetUrl": "https://...", "plan": "one_time|monitoring" }.
 * Stores validated leads in a non-web-accessible JSONL file (above DOCUMENT_ROOT when writable,
 * or dotfile fallback blocked by .htaccess). Never exposes stored records via HTTP.
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

function respondJson(int $status, array $payload): never {
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    respondJson(405, ['error' => 'Method not allowed. Use POST JSON.']);
}

// Same-origin guard
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $originHost = strtolower((string) parse_url($origin, PHP_URL_HOST));
    $serverHost = strtolower((string) preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
    $allowedHosts = array_filter([$serverHost, 'complyos.online', 'www.complyos.online']);
    if (!in_array($originHost, $allowedHosts, true)) {
        respondJson(403, ['error' => 'Cross-origin requests are not permitted.']);
    }
}

// Per-IP rate limit (10 submissions per hour, hashed IP)
function checkSubRateLimit(): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $dir = rtrim(sys_get_temp_dir(), '/\\') . '/comply_os_sub_rl';
    if (!@is_dir($dir) && !@mkdir($dir, 0700, true)) {
        return;
    }
    $file = $dir . '/' . hash('sha256', 'comply_sub:' . $ip) . '.json';
    $now = time();
    $window = 3600;
    $limit = 10;
    $hits = [];
    if (@is_file($file)) {
        $raw = @file_get_contents($file);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (is_array($decoded)) {
            $hits = array_values(array_filter($decoded, static fn($t): bool => is_int($t) && ($now - $t) < $window));
        }
    }
    if (count($hits) >= $limit) {
        header('Retry-After: 300');
        respondJson(429, ['error' => 'Too many requests. Please try again later.']);
    }
    $hits[] = $now;
    @file_put_contents($file, json_encode($hits), LOCK_EX);
}

checkSubRateLimit();

$rawBody = file_get_contents('php://input', false, null, 0, 4096);
if ($rawBody === false || trim($rawBody) === '') {
    respondJson(400, ['error' => 'Request body must be valid JSON.']);
}
$input = json_decode($rawBody, true);
if (!is_array($input)) {
    respondJson(400, ['error' => 'Invalid JSON payload.']);
}

$email = strtolower(trim((string) ($input['email'] ?? '')));
if ($email === '' || strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    respondJson(400, ['error' => 'Please enter a valid email address.']);
}

$targetUrl = trim((string) ($input['targetUrl'] ?? ''));
if (strlen($targetUrl) > 300) {
    $targetUrl = substr($targetUrl, 0, 300);
}
if ($targetUrl !== '' && !preg_match('#^https?://[a-zA-Z0-9._:/?#\[\]@!$&\'()*+,;=-]+$#', $targetUrl)) {
    $targetUrl = '';
}

$planRaw = trim((string) ($input['plan'] ?? 'one_time'));
$plan = in_array($planRaw, ['one_time', 'monitoring'], true) ? $planRaw : 'one_time';

$grade = substr(preg_replace('/[^A-F+\-]/', '', strtoupper((string) ($input['grade'] ?? ''))) ?? '', 0, 3);
$score = isset($input['score']) && is_numeric($input['score']) ? max(0, min(100, (int) $input['score'])) : null;
$note = trim(strip_tags((string) ($input['note'] ?? '')));
if (strlen($note) > 300) {
    $note = substr($note, 0, 300);
}

$record = [
    'id' => 'sub_' . bin2hex(random_bytes(6)),
    'createdAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
    'email' => $email,
    'targetUrl' => $targetUrl,
    'plan' => $plan,
    'freeGrade' => $grade,
    'freeScore' => $score,
    ...( $note !== '' ? ['note' => $note] : [] ),
];

$line = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";

// Prefer storing leads ABOVE DOCUMENT_ROOT (outside webroot entirely)
$candidates = [];
$docRoot = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
if ($docRoot !== '') {
    $parentDir = dirname($docRoot);
    if ($parentDir !== '' && $parentDir !== $docRoot) {
        $candidates[] = $parentDir . '/.comply_os_leads.jsonl';
    }
}
$candidates[] = __DIR__ . '/.leads.jsonl';

$saved = false;
foreach ($candidates as $path) {
    $written = @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
    if ($written !== false) {
        @chmod($path, 0600);
        $saved = true;
        break;
    }
}

if (!$saved) {
    respondJson(503, [
        'error' => 'Subscription storage is temporarily unavailable. Please copy your brief and contact our team directly.',
    ]);
}

respondJson(200, [
    'ok' => true,
    'id' => $record['id'],
    'plan' => $plan,
    'email' => $email,
    'targetUrl' => $targetUrl,
    'createdAt' => $record['createdAt'],
]);
