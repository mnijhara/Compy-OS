<?php
declare(strict_types=1);

/**
 * Comply OS — magic-link account API (no passwords).
 *
 * POST JSON, one of:
 *   { "action": "request",       "email": "..." }
 *   { "action": "verify",        "token": "..." }
 *   { "action": "subscriptions", "session": "..." }
 *   { "action": "cancel",        "session": "...", "subscriptionId": "sub_..." }
 *
 * Magic-link tokens and session tokens are random; only their SHA-256
 * hashes are stored (non-web-accessible JSONL above DOCUMENT_ROOT).
 * "request" always returns ok — no account enumeration.
 */

require __DIR__ . '/billing-config.php';

const ACCOUNT_FROM = 'alerts@complyos.online';
const ACCOUNT_SITE = 'https://complyos.online/';
const MAGIC_LINK_TTL = 1800;        // 30 minutes
const SESSION_TTL = 30 * 86400;     // 30 days

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    complyBillingJson(405, ['ok' => false, 'error' => 'Method not allowed. Use POST JSON.']);
}

// Same-origin guard (same as checkout.php)
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $originHost = strtolower((string) parse_url($origin, PHP_URL_HOST));
    $serverHost = strtolower((string) preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
    if (!in_array($originHost, array_filter([$serverHost, 'complyos.online', 'www.complyos.online']), true)) {
        complyBillingJson(403, ['ok' => false, 'error' => 'Cross-origin requests are not permitted.']);
    }
}

$rawBody = file_get_contents('php://input', false, null, 0, 4096);
$input = $rawBody !== false ? json_decode($rawBody, true) : null;
if (!is_array($input)) {
    complyBillingJson(400, ['ok' => false, 'error' => 'Invalid JSON payload.']);
}
$action = (string) ($input['action'] ?? '');

/** Resolve a store file for reading: above docroot first, then __DIR__. */
function accountStoreReadPath(string $name): ?string
{
    $docRoot = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
    $candidates = [];
    if ($docRoot !== '') {
        $candidates[] = dirname($docRoot) . '/.' . $name;
    }
    $candidates[] = __DIR__ . '/.' . $name;
    foreach ($candidates as $path) {
        if (@is_file($path)) {
            return $path;
        }
    }
    return complyBillingStorePath($name);
}

/** @return array<int, array<string, mixed>> */
function accountReadJsonl(string $name): array
{
    $path = accountStoreReadPath($name);
    if ($path === null || !@is_file($path)) {
        return [];
    }
    $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        return [];
    }
    $records = [];
    foreach ($lines as $line) {
        $decoded = json_decode($line, true);
        if (is_array($decoded)) {
            $records[] = $decoded;
        }
    }
    return $records;
}

/**
 * Subscriptions for an email from the entitlement ledger: latest merged
 * record per subscriptionId, newest fields winning.
 *
 * @return array<int, array<string, mixed>>
 */
function accountSubscriptionsForEmail(string $email): array
{
    $byId = [];
    foreach (accountReadJsonl('comply_os_subscriptions.jsonl') as $record) {
        $id = (string) ($record['subscriptionId'] ?? '');
        if ($id === '') {
            continue;
        }
        $merged = $byId[$id] ?? [];
        foreach ($record as $key => $value) {
            if ($value !== null && $value !== '') {
                $merged[$key] = $value;
            }
        }
        $byId[$id] = $merged;
    }
    $out = [];
    foreach ($byId as $id => $record) {
        if (strtolower((string) ($record['email'] ?? '')) !== $email) {
            continue;
        }
        $out[] = [
            'subscriptionId' => $id,
            'plan' => (string) ($record['plan'] ?? ''),
            'cycle' => (string) ($record['cycle'] ?? ''),
            'domain' => (string) ($record['domain'] ?? ''),
            'status' => (string) ($record['status'] ?? 'unknown'),
            'currentEnd' => $record['currentEnd'] ?? null,
        ];
    }
    return $out;
}

/** Email for a valid session token, or null. */
function accountSessionEmail(string $session): ?string
{
    if ($session === '' || strlen($session) > 200) {
        return null;
    }
    $hash = hash('sha256', $session);
    $email = null;
    foreach (accountReadJsonl('comply_os_sessions.jsonl') as $record) {
        if (($record['tokenHash'] ?? '') !== $hash) {
            continue;
        }
        if (($record['event'] ?? '') === 'session_created'
            && (int) ($record['expiresAt'] ?? 0) > time()) {
            $email = strtolower((string) ($record['email'] ?? ''));
        } elseif (($record['event'] ?? '') === 'session_revoked') {
            $email = null;
        }
    }
    return ($email === null || $email === '') ? null : $email;
}

function accountRequireSession(array $input): string
{
    $email = accountSessionEmail((string) ($input['session'] ?? ''));
    if ($email === null) {
        complyBillingJson(401, ['ok' => false, 'error' => 'Session expired. Request a new sign-in link.']);
    }
    return $email;
}

if ($action === 'request') {
    $email = strtolower(trim((string) ($input['email'] ?? '')));
    $valid = $email !== '' && strlen($email) <= 254
        && filter_var($email, FILTER_VALIDATE_EMAIL) !== false;

    if ($valid) {
        // Simple rate limit: max 5 links per email and 20 per IP per hour.
        // Over-limit requests still return ok, they just send nothing.
        $ipHash = hash('sha256', 'comply_account:' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
        $since = time() - 3600;
        $byEmail = 0;
        $byIp = 0;
        foreach (accountReadJsonl('comply_os_magic_links.jsonl') as $record) {
            if (($record['event'] ?? '') !== 'link_requested'
                || (int) ($record['createdAt'] ?? 0) < $since) {
                continue;
            }
            if (($record['email'] ?? '') === $email) {
                $byEmail++;
            }
            if (($record['ipHash'] ?? '') === $ipHash) {
                $byIp++;
            }
        }
        if ($byEmail < 5 && $byIp < 20) {
            $token = bin2hex(random_bytes(32));
            $stored = complyBillingAppend('comply_os_magic_links.jsonl', [
                'event' => 'link_requested',
                'tokenHash' => hash('sha256', $token),
                'email' => $email,
                'ipHash' => $ipHash,
                'createdAt' => time(),
                'expiresAt' => time() + MAGIC_LINK_TTL,
            ]);
            if ($stored) {
                $link = ACCOUNT_SITE . '?account_token=' . $token;
                $body = "Hello,\n\nUse this link to sign in to your Comply OS account:\n\n"
                    . $link . "\n\nThe link works once and expires in 30 minutes. "
                    . "If you did not request it, ignore this email — nothing changes.\n\n"
                    . "— Comply OS\n";
                @mail(
                    $email,
                    'Your Comply OS sign-in link',
                    $body,
                    implode("\r\n", [
                        'From: Comply OS <' . ACCOUNT_FROM . '>',
                        'Reply-To: ' . ACCOUNT_FROM,
                        'Content-Type: text/plain; charset=UTF-8',
                    ])
                );
            }
        }
    }
    // Always ok: never reveal whether the email has an account.
    complyBillingJson(200, [
        'ok' => true,
        'message' => 'If that email has a Comply OS account, a sign-in link is on its way.',
    ]);
}

if ($action === 'verify') {
    $token = trim((string) ($input['token'] ?? ''));
    if ($token === '' || strlen($token) > 200) {
        complyBillingJson(400, ['ok' => false, 'error' => 'Invalid or expired sign-in link.']);
    }
    $hash = hash('sha256', $token);
    $email = null;
    $used = false;
    foreach (accountReadJsonl('comply_os_magic_links.jsonl') as $record) {
        if (($record['tokenHash'] ?? '') !== $hash) {
            continue;
        }
        if (($record['event'] ?? '') === 'link_requested'
            && (int) ($record['expiresAt'] ?? 0) > time()) {
            $email = strtolower((string) ($record['email'] ?? ''));
        } elseif (($record['event'] ?? '') === 'link_used') {
            $used = true;
        }
    }
    if ($email === null || $email === '' || $used) {
        complyBillingJson(400, ['ok' => false, 'error' => 'Invalid or expired sign-in link. Request a new one.']);
    }
    complyBillingAppend('comply_os_magic_links.jsonl', [
        'event' => 'link_used',
        'tokenHash' => $hash,
        'email' => $email,
        'usedAt' => time(),
    ]);
    $session = bin2hex(random_bytes(32));
    complyBillingAppend('comply_os_sessions.jsonl', [
        'event' => 'session_created',
        'tokenHash' => hash('sha256', $session),
        'email' => $email,
        'createdAt' => time(),
        'expiresAt' => time() + SESSION_TTL,
    ]);
    complyBillingJson(200, [
        'ok' => true,
        'session' => $session,
        'email' => $email,
        'subscriptions' => accountSubscriptionsForEmail($email),
    ]);
}

if ($action === 'subscriptions') {
    $email = accountRequireSession($input);
    complyBillingJson(200, [
        'ok' => true,
        'email' => $email,
        'subscriptions' => accountSubscriptionsForEmail($email),
    ]);
}

if ($action === 'cancel') {
    $email = accountRequireSession($input);
    $subscriptionId = trim((string) ($input['subscriptionId'] ?? ''));
    $owned = null;
    foreach (accountSubscriptionsForEmail($email) as $sub) {
        if ($sub['subscriptionId'] === $subscriptionId) {
            $owned = $sub;
            break;
        }
    }
    if ($owned === null) {
        complyBillingJson(404, ['ok' => false, 'error' => 'Subscription not found on this account.']);
    }
    if (in_array($owned['status'], ['cancelled', 'completed'], true)) {
        complyBillingJson(200, [
            'ok' => true,
            'message' => 'This subscription is already cancelled.',
            'subscriptions' => accountSubscriptionsForEmail($email),
        ]);
    }

    $config = complyBillingConfig();
    $keyId = (string) ($config['RAZORPAY_KEY_ID'] ?? '');
    $keySecret = (string) ($config['RAZORPAY_KEY_SECRET'] ?? '');
    $razorpayOk = false;
    if ($keyId !== '' && $keySecret !== '' && str_starts_with($subscriptionId, 'sub_')) {
        $ch = curl_init(
            'https://api.razorpay.com/v1/subscriptions/'
            . rawurlencode($subscriptionId) . '/cancel'
        );
        if ($ch !== false) {
            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 20,
                CURLOPT_USERPWD => $keyId . ':' . $keySecret,
                CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
                CURLOPT_POSTFIELDS => json_encode(['cancel_at_cycle_end' => 1]),
            ]);
            $body = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
            $razorpayOk = is_string($body) && $status >= 200 && $status < 300;
        }
    }

    // Record the request either way; the webhook confirms final status.
    complyBillingAppend('comply_os_subscriptions.jsonl', [
        'event' => $razorpayOk ? 'cancelled' : 'cancel_requested',
        'receivedAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
        'subscriptionId' => $subscriptionId,
        'email' => $email,
        'domain' => $owned['domain'],
        'plan' => $owned['plan'],
        'cycle' => $owned['cycle'],
        // Keep the current status (usually active) so monitoring runs to
        // the end of the paid period; Razorpay's subscription.cancelled
        // webhook flips it to cancelled at cycle end.
        'status' => $owned['status'],
        'cancelRequested' => true,
        'currentEnd' => $owned['currentEnd'],
    ]);

    complyBillingJson(200, [
        'ok' => true,
        'message' => $razorpayOk
            ? 'Subscription cancelled. Access continues until the end of the paid period.'
            : 'Cancellation recorded. We will confirm by email; access continues until the end of the paid period.',
        'subscriptions' => accountSubscriptionsForEmail($email),
    ]);
}

complyBillingJson(400, ['ok' => false, 'error' => 'Unknown action.']);
