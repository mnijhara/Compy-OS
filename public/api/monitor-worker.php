<?php
declare(strict_types=1);

/**
 * Comply OS — subscription monitoring worker (CLI / cron only).
 *
 * Re-scans active subscribers' domains and emails alerts when something
 * changes or is about to break: certificate expiry, DMARC/SPF changes,
 * removed security headers, site unreachable. Also sends a monthly
 * summary per domain.
 *
 * Usage (cron, e.g. hourly — cadence is enforced internally):
 *   php monitor-worker.php [--dry-run] [--force] [--summary]
 *                          [--docroot=/path/to/public_html]
 *
 * Cadence: Watch = weekly, Growth = daily, unless --force.
 * --dry-run prints what would happen; sends no email, writes nothing.
 *
 * Storage (above DOCUMENT_ROOT when known, else next to this script):
 *   .comply_os_subscriptions.jsonl      (read: entitlement ledger)
 *   .comply_os_monitor_snapshots.json   (read/write: last snapshot)
 *   .comply_os_monitor_log.jsonl        (append: run log)
 *
 * In CLI, DOCUMENT_ROOT is usually unset, so pass --docroot or set the
 * COMPLYOS_DOCROOT environment variable in cron so the worker finds the
 * same ledger the web endpoints write.
 */

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "This script runs from the command line only.\n";
    exit(1);
}

$flags = ['dry-run' => false, 'force' => false, 'summary' => false];
foreach (array_slice($argv ?? [], 1) as $arg) {
    if ($arg === '--dry-run') {
        $flags['dry-run'] = true;
    } elseif ($arg === '--force') {
        $flags['force'] = true;
    } elseif ($arg === '--summary') {
        $flags['summary'] = true;
    } elseif (str_starts_with($arg, '--docroot=')) {
        $_SERVER['DOCUMENT_ROOT'] = substr($arg, strlen('--docroot='));
    } elseif ($arg === '--help' || $arg === '-h') {
        echo "Usage: php monitor-worker.php [--dry-run] [--force] [--summary] [--docroot=PATH]\n";
        exit(0);
    } else {
        fwrite(STDERR, "Unknown argument: {$arg}\n");
        exit(2);
    }
}
if (empty($_SERVER['DOCUMENT_ROOT'])) {
    $envDocRoot = getenv('COMPLYOS_DOCROOT');
    if (is_string($envDocRoot) && $envDocRoot !== '') {
        $_SERVER['DOCUMENT_ROOT'] = $envDocRoot;
    }
}

require __DIR__ . '/billing-config.php';

const MONITOR_FROM = 'alerts@complyos.online';
const MONITOR_SITE = 'https://complyos.online/';
const CERT_THRESHOLDS = [30, 14, 7, 3, 1];
const WATCHED_HEADERS = [
    'strict-transport-security' => 'Strict-Transport-Security (HSTS)',
    'content-security-policy' => 'Content-Security-Policy',
    'x-content-type-options' => 'X-Content-Type-Options',
    'x-frame-options' => 'X-Frame-Options / frame-ancestors',
    'referrer-policy' => 'Referrer-Policy',
];

function monitorLog(string $message): void
{
    echo '[' . gmdate('Y-m-d H:i:s') . ' UTC] ' . $message . "\n";
}

/** Resolve a store file for reading: above docroot first, then __DIR__. */
function monitorStoreReadPath(string $name): ?string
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
function monitorReadJsonl(?string $path): array
{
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
 * Latest merged record per subscriptionId; only status "active" counts.
 * Fields merge across events because later webhook events may omit
 * email/domain that checkout_created recorded.
 *
 * @return array<int, array<string, mixed>>
 */
function monitorActiveSubscriptions(): array
{
    $records = monitorReadJsonl(monitorStoreReadPath('comply_os_subscriptions.jsonl'));
    $byId = [];
    foreach ($records as $record) {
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
    $active = [];
    $seen = [];
    foreach ($byId as $record) {
        if (($record['status'] ?? '') !== 'active') {
            continue;
        }
        $email = strtolower(trim((string) ($record['email'] ?? '')));
        $domain = strtolower(trim((string) ($record['domain'] ?? '')));
        if ($email === '' || $domain === '') {
            continue;
        }
        $dedupeKey = $email . '|' . $domain;
        if (isset($seen[$dedupeKey])) {
            continue;
        }
        $seen[$dedupeKey] = true;
        $record['email'] = $email;
        $record['domain'] = $domain;
        $active[] = $record;
    }
    return $active;
}

function monitorValidDomain(string $domain): bool
{
    return (bool) preg_match('/^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/', $domain);
}

/**
 * Resolve A/AAAA records; return true only if at least one address exists
 * and every resolved address is public (SSRF guard).
 */
function monitorHostIsPublic(string $host): bool
{
    if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
        return monitorIpIsPublic($host);
    }
    $ips = [];
    $a = @dns_get_record($host, DNS_A);
    if (is_array($a)) {
        foreach ($a as $row) {
            if (!empty($row['ip'])) {
                $ips[] = (string) $row['ip'];
            }
        }
    }
    $aaaa = @dns_get_record($host, DNS_AAAA);
    if (is_array($aaaa)) {
        foreach ($aaaa as $row) {
            if (!empty($row['ipv6'])) {
                $ips[] = (string) $row['ipv6'];
            }
        }
    }
    if ($ips === []) {
        return false;
    }
    foreach ($ips as $ip) {
        if (!monitorIpIsPublic($ip)) {
            return false;
        }
    }
    return true;
}

function monitorIpIsPublic(string $ip): bool
{
    if (str_contains($ip, ':')) {
        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }
    return filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    ) !== false;
}

/**
 * TLS certificate check. Tries a verified connection first; if that
 * fails, retries without verification purely to read the certificate
 * (expiry/issuer) and flags it invalid.
 *
 * @return array{ok: bool, valid: bool, expiresAt: ?string, daysRemaining: ?int, issuer: ?string, error: ?string}
 */
function monitorCheckTls(string $domain): array
{
    $result = [
        'ok' => false, 'valid' => false, 'expiresAt' => null,
        'daysRemaining' => null, 'issuer' => null, 'error' => null,
    ];
    foreach ([true, false] as $verify) {
        $context = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => $verify,
                'verify_peer_name' => $verify,
                'peer_name' => $domain,
                'SNI_enabled' => true,
                'timeout' => 10,
            ],
        ]);
        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client(
            'ssl://' . $domain . ':443',
            $errno,
            $errstr,
            10,
            STREAM_CLIENT_CONNECT,
            $context
        );
        if ($socket === false) {
            $result['error'] = $errstr !== '' ? $errstr : 'TLS connection failed';
            continue;
        }
        $params = stream_context_get_params($socket);
        fclose($socket);
        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        if ($cert === null) {
            $result['error'] = 'No certificate presented';
            continue;
        }
        $parsed = @openssl_x509_parse($cert);
        if (!is_array($parsed) || empty($parsed['validTo_time_t'])) {
            $result['error'] = 'Certificate could not be parsed';
            continue;
        }
        $expires = (int) $parsed['validTo_time_t'];
        $result['ok'] = true;
        $result['valid'] = $verify;
        $result['expiresAt'] = gmdate('Y-m-d', $expires);
        $result['daysRemaining'] = (int) floor(($expires - time()) / 86400);
        $issuer = $parsed['issuer']['O'] ?? ($parsed['issuer']['CN'] ?? null);
        $result['issuer'] = is_string($issuer) ? $issuer : null;
        $result['error'] = $verify ? null : 'Certificate failed verification';
        return $result;
    }
    return $result;
}

/** @return array<int, string> TXT record strings for a host (joined chunks). */
function monitorTxtRecords(string $host): array
{
    $rows = @dns_get_record($host, DNS_TXT);
    $out = [];
    if (is_array($rows)) {
        foreach ($rows as $row) {
            if (isset($row['txt']) && is_string($row['txt'])) {
                $out[] = trim($row['txt']);
            } elseif (isset($row['entries']) && is_array($row['entries'])) {
                $out[] = trim(implode('', array_map('strval', $row['entries'])));
            }
        }
    }
    sort($out);
    return $out;
}

/**
 * Email DNS snapshot: SPF, DMARC, MX, CAA as comparable strings.
 *
 * @return array{spf: ?string, dmarc: ?string, mx: array<int,string>, caa: array<int,string>}
 */
function monitorCheckDns(string $domain): array
{
    $spf = null;
    foreach (monitorTxtRecords($domain) as $txt) {
        if (stripos($txt, 'v=spf1') === 0) {
            $spf = $txt;
            break;
        }
    }
    $dmarc = null;
    foreach (monitorTxtRecords('_dmarc.' . $domain) as $txt) {
        if (stripos($txt, 'v=DMARC1') === 0) {
            $dmarc = $txt;
            break;
        }
    }
    $mx = [];
    $mxRows = @dns_get_record($domain, DNS_MX);
    if (is_array($mxRows)) {
        foreach ($mxRows as $row) {
            if (!empty($row['target'])) {
                $mx[] = strtolower(rtrim((string) $row['target'], '.'))
                    . ' (' . (int) ($row['pri'] ?? 0) . ')';
            }
        }
    }
    sort($mx);
    $caa = [];
    if (defined('DNS_CAA')) {
        $caaRows = @dns_get_record($domain, DNS_CAA);
        if (is_array($caaRows)) {
            foreach ($caaRows as $row) {
                $caa[] = trim(((string) ($row['tag'] ?? '')) . ' ' . ((string) ($row['value'] ?? '')));
            }
        }
    }
    sort($caa);
    return ['spf' => $spf, 'dmarc' => $dmarc, 'mx' => $mx, 'caa' => $caa];
}

/**
 * Security headers over HTTPS, following up to 3 redirects manually so
 * every hop is SSRF-checked. frame-ancestors in CSP counts as
 * X-Frame-Options protection.
 *
 * @return array{reachable: bool, status: ?int, headers: array<string, ?string>, error: ?string}
 */
function monitorCheckHeaders(string $domain): array
{
    $headers = array_fill_keys(array_keys(WATCHED_HEADERS), null);
    $url = 'https://' . $domain . '/';
    $status = null;
    for ($hop = 0; $hop <= 3; $hop++) {
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));
        if ($host === '' || !monitorValidDomain($host) || !monitorHostIsPublic($host)) {
            return ['reachable' => false, 'status' => $status, 'headers' => $headers,
                'error' => 'Host did not resolve to a public address'];
        }
        $ch = curl_init($url);
        if ($ch === false) {
            return ['reachable' => false, 'status' => $status, 'headers' => $headers,
                'error' => 'Could not initialise HTTP client'];
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_NOBODY => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_USERAGENT => 'ComplyOS-Monitor/1.0 (+https://complyos.online/)',
            CURLOPT_HTTPHEADER => ['Accept: text/html,*/*;q=0.1'],
        ]);
        $response = curl_exec($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);
        if ($response === false || $errno !== 0) {
            return ['reachable' => false, 'status' => $status > 0 ? $status : null,
                'headers' => $headers, 'error' => $error !== '' ? $error : 'HTTP request failed'];
        }
        $rawHeaders = substr((string) $response, 0, $headerSize);
        $parsed = [];
        foreach (preg_split('/\r\n|\n/', $rawHeaders) ?: [] as $line) {
            $pos = strpos($line, ':');
            if ($pos !== false) {
                $parsed[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
            }
        }
        if ($status >= 300 && $status < 400 && !empty($parsed['location']) && $hop < 3) {
            $location = $parsed['location'];
            if (str_starts_with($location, '/')) {
                $location = 'https://' . $host . $location;
            }
            if (str_starts_with(strtolower($location), 'https://')) {
                $url = $location;
                continue;
            }
        }
        foreach (array_keys(WATCHED_HEADERS) as $name) {
            $headers[$name] = $parsed[$name] ?? null;
        }
        if ($headers['x-frame-options'] === null
            && $headers['content-security-policy'] !== null
            && stripos($headers['content-security-policy'], 'frame-ancestors') !== false) {
            $headers['x-frame-options'] = 'frame-ancestors (via CSP)';
        }
        return ['reachable' => $status > 0 && $status < 500, 'status' => $status,
            'headers' => $headers, 'error' => $status >= 500 ? 'HTTP ' . $status : null];
    }
    return ['reachable' => false, 'status' => $status, 'headers' => $headers,
        'error' => 'Too many redirects'];
}

function monitorDmarcPolicy(?string $dmarc): ?string
{
    if ($dmarc === null) {
        return null;
    }
    return preg_match('/\bp\s*=\s*(none|quarantine|reject)\b/i', $dmarc, $m)
        ? strtolower($m[1]) : null;
}

function monitorDmarcPct(?string $dmarc): int
{
    if ($dmarc !== null && preg_match('/\bpct\s*=\s*(\d{1,3})\b/i', $dmarc, $m)) {
        return max(0, min(100, (int) $m[1]));
    }
    return 100;
}

function monitorSpfStrength(?string $spf): int
{
    if ($spf === null) {
        return 0;
    }
    if (preg_match('/-all\b/', $spf)) {
        return 3;
    }
    if (preg_match('/~all\b/', $spf)) {
        return 2;
    }
    if (preg_match('/[?+]all\b/', $spf)) {
        return 1;
    }
    return 2;
}

/**
 * Compare previous snapshot with current checks; build alert items.
 * Each item: key (dedupe), title, detail lines, fix hint.
 *
 * @param array<string, mixed>|null $prev
 * @param array<string, mixed> $now
 * @return array<int, array{key: string, title: string, detail: string, fix: string}>
 */
function monitorBuildAlerts(string $domain, ?array $prev, array $now): array
{
    $alerts = [];
    $tls = $now['tls'];
    $dns = $now['dns'];
    $http = $now['http'];

    // --- Certificate ---
    if (!$tls['ok']) {
        $alerts[] = [
            'key' => 'tls-unreachable-' . gmdate('Y-m-d'),
            'title' => 'certificate could not be checked',
            'detail' => 'We could not read the TLS certificate for ' . $domain . '.'
                . ($tls['error'] ? ' Error: ' . $tls['error'] : ''),
            'fix' => 'Check the site loads over HTTPS and port 443 is open.',
        ];
    } elseif (!$tls['valid']) {
        $alerts[] = [
            'key' => 'tls-invalid-' . (string) $tls['expiresAt'],
            'title' => 'certificate is invalid',
            'detail' => 'The certificate for ' . $domain . ' failed verification'
                . ' (expires ' . (string) $tls['expiresAt'] . '). Browsers may warn visitors.',
            'fix' => 'Renew/reissue the certificate and install the full chain.',
        ];
    } elseif ($tls['daysRemaining'] !== null && $tls['daysRemaining'] < 0) {
        $alerts[] = [
            'key' => 'tls-expired-' . (string) $tls['expiresAt'],
            'title' => 'certificate has expired',
            'detail' => 'The certificate for ' . $domain . ' expired on '
                . (string) $tls['expiresAt'] . '.',
            'fix' => 'Renew the certificate immediately — visitors are seeing browser warnings.',
        ];
    } elseif ($tls['daysRemaining'] !== null) {
        foreach (CERT_THRESHOLDS as $threshold) {
            if ($tls['daysRemaining'] <= $threshold) {
                // Key includes threshold + expiry date: one alert per
                // threshold crossing, never daily spam.
                $alerts[] = [
                    'key' => 'tls-' . $threshold . 'd-' . (string) $tls['expiresAt'],
                    'title' => 'certificate expires in ' . $tls['daysRemaining'] . ' day'
                        . ($tls['daysRemaining'] === 1 ? '' : 's'),
                    'detail' => 'The TLS certificate for ' . $domain . ' expires on '
                        . (string) $tls['expiresAt']
                        . ($tls['issuer'] ? ' (issuer: ' . $tls['issuer'] . ')' : '') . '.',
                    'fix' => 'Renew before expiry; enable auto-renewal (e.g. Let\'s Encrypt / your host) so this never recurs.',
                ];
                break;
            }
        }
    }

    // --- Reachability ---
    if (!$http['reachable']) {
        $alerts[] = [
            'key' => 'unreachable-' . gmdate('Y-m-d'),
            'title' => 'site unreachable',
            'detail' => 'https://' . $domain . '/ did not respond normally.'
                . ($http['error'] ? ' Error: ' . $http['error'] : '')
                . ($http['status'] ? ' HTTP status: ' . $http['status'] : ''),
            'fix' => 'Check hosting, DNS and that HTTPS is serving. If this was planned maintenance, no action needed.',
        ];
    }

    if ($prev !== null) {
        $prevDns = is_array($prev['dns'] ?? null) ? $prev['dns'] : [];
        $prevHttp = is_array($prev['http'] ?? null) ? $prev['http'] : [];
        $prevHeaders = is_array($prevHttp['headers'] ?? null) ? $prevHttp['headers'] : [];

        // --- DMARC changed / removed / weakened ---
        $prevDmarc = $prevDns['dmarc'] ?? null;
        if ($prevDmarc !== $dns['dmarc']) {
            $rank = ['none' => 0, 'quarantine' => 1, 'reject' => 2];
            $prevRank = $rank[monitorDmarcPolicy(is_string($prevDmarc) ? $prevDmarc : null) ?? ''] ?? -1;
            $nowRank = $rank[monitorDmarcPolicy($dns['dmarc']) ?? ''] ?? -1;
            $weakened = $dns['dmarc'] === null || $nowRank < $prevRank
                || monitorDmarcPct($dns['dmarc']) < monitorDmarcPct(is_string($prevDmarc) ? $prevDmarc : null);
            $alerts[] = [
                'key' => 'dmarc-' . hash('sha256', (string) $prevDmarc . '>' . (string) $dns['dmarc']),
                'title' => $dns['dmarc'] === null
                    ? 'DMARC record removed'
                    : ($weakened ? 'DMARC protection weakened' : 'DMARC record changed'),
                'detail' => "Before: " . ($prevDmarc ?? '(none)') . "\nAfter:  " . ($dns['dmarc'] ?? '(none)'),
                'fix' => 'If this was not you, restore the DMARC TXT record at _dmarc.' . $domain
                    . ' and check who changed DNS. Aim for p=reject with pct=100.',
            ];
        }

        // --- SPF changed / removed / weakened ---
        $prevSpf = $prevDns['spf'] ?? null;
        if ($prevSpf !== $dns['spf']) {
            $weakened = monitorSpfStrength($dns['spf'])
                < monitorSpfStrength(is_string($prevSpf) ? $prevSpf : null);
            $alerts[] = [
                'key' => 'spf-' . hash('sha256', (string) $prevSpf . '>' . (string) $dns['spf']),
                'title' => $dns['spf'] === null
                    ? 'SPF record removed'
                    : ($weakened ? 'SPF protection weakened' : 'SPF record changed'),
                'detail' => "Before: " . ($prevSpf ?? '(none)') . "\nAfter:  " . ($dns['spf'] ?? '(none)'),
                'fix' => 'If this was not you, restore the SPF TXT record and end it with -all.',
            ];
        }

        // --- MX / CAA changed ---
        foreach (['mx' => 'MX (mail server) records', 'caa' => 'CAA records'] as $field => $label) {
            $before = is_array($prevDns[$field] ?? null) ? $prevDns[$field] : [];
            if ($before !== $dns[$field]) {
                $alerts[] = [
                    'key' => $field . '-' . hash('sha256', json_encode($before) . '>' . json_encode($dns[$field])),
                    'title' => $label . ' changed',
                    'detail' => 'Before: ' . ($before ? implode(', ', $before) : '(none)')
                        . "\nAfter:  " . ($dns[$field] ? implode(', ', $dns[$field]) : '(none)'),
                    'fix' => 'Confirm this DNS change was intended; unexpected MX changes can divert email.',
                ];
            }
        }

        // --- Security header removed ---
        if ($http['reachable']) {
            foreach (WATCHED_HEADERS as $name => $label) {
                $before = $prevHeaders[$name] ?? null;
                if ($before !== null && ($http['headers'][$name] ?? null) === null) {
                    $alerts[] = [
                        'key' => 'header-removed-' . $name . '-' . hash('sha256', (string) $before),
                        'title' => $label . ' header removed',
                        'detail' => "Before: {$label}: {$before}\nAfter:  (header missing)",
                        'fix' => 'Restore the ' . $label . ' header — a recent deploy or server change may have dropped it.',
                    ];
                }
            }
        }
    }
    return $alerts;
}

/** Plain-language current issues, for the monthly summary. */
function monitorCurrentIssues(array $now): array
{
    $issues = [];
    $tls = $now['tls'];
    if (!$tls['ok'] || !$tls['valid']) {
        $issues[] = 'TLS certificate problem' . ($tls['error'] ? ' (' . $tls['error'] . ')' : '');
    } elseif ($tls['daysRemaining'] !== null && $tls['daysRemaining'] <= 30) {
        $issues[] = 'Certificate expires in ' . $tls['daysRemaining'] . ' days (' . $tls['expiresAt'] . ')';
    }
    if (!$now['http']['reachable']) {
        $issues[] = 'Site unreachable over HTTPS';
    }
    if ($now['dns']['dmarc'] === null) {
        $issues[] = 'No DMARC record — email domain can be spoofed';
    } elseif (monitorDmarcPolicy($now['dns']['dmarc']) !== 'reject') {
        $issues[] = 'DMARC not yet at p=reject';
    }
    if ($now['dns']['spf'] === null) {
        $issues[] = 'No SPF record';
    }
    foreach (WATCHED_HEADERS as $name => $label) {
        if (($now['http']['headers'][$name] ?? null) === null && $now['http']['reachable']) {
            $issues[] = 'Missing ' . $label . ' header';
        }
    }
    return $issues;
}

function monitorSendEmail(string $to, string $subject, string $body, bool $dryRun): bool
{
    if ($dryRun) {
        monitorLog("[dry-run] Would email {$to}: {$subject}");
        return true;
    }
    $headers = implode("\r\n", [
        'From: Comply OS <' . MONITOR_FROM . '>',
        'Reply-To: ' . MONITOR_FROM,
        'Content-Type: text/plain; charset=UTF-8',
        'X-Mailer: ComplyOS-Monitor',
    ]);
    $sent = @mail($to, $subject, $body, $headers);
    monitorSendSlack($subject, $body);
    return $sent;
}

/** Optional Slack alert mirror (config SLACK_WEBHOOK_URL). Best-effort. */
function monitorSendSlack(string $subject, string $body): void
{
    $url = (string) (complyBillingConfig()['SLACK_WEBHOOK_URL'] ?? '');
    if ($url === '' || !str_starts_with($url, 'https://hooks.slack.com/')) {
        return;
    }
    $payload = json_encode(['text' => '*' . $subject . "*\n" . mb_substr($body, 0, 2500)]);
    $ch = curl_init($url);
    if ($ch === false) {
        return;
    }
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $payload,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 8,
    ]);
    @curl_exec($ch);
    curl_close($ch);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

$dryRun = $flags['dry-run'];
$snapshotPath = monitorStoreReadPath('comply_os_monitor_snapshots.json')
    ?? complyBillingStorePath('comply_os_monitor_snapshots.json');
$snapshots = [];
if ($snapshotPath !== null && @is_file($snapshotPath)) {
    $decoded = json_decode((string) @file_get_contents($snapshotPath), true);
    if (is_array($decoded)) {
        $snapshots = $decoded;
    }
}

$subscriptions = monitorActiveSubscriptions();
monitorLog(count($subscriptions) . ' active subscription domain(s)'
    . ($dryRun ? ' [dry-run]' : '') . ($flags['force'] ? ' [force]' : ''));

$nowTs = time();
$currentMonth = gmdate('Y-m');

foreach ($subscriptions as $sub) {
    $email = (string) $sub['email'];
    $domain = (string) $sub['domain'];
    $plan = strtolower((string) ($sub['plan'] ?? 'watch'));
    $key = $email . '|' . $domain;
    $state = is_array($snapshots[$key] ?? null) ? $snapshots[$key] : [];
    $prevSnapshot = is_array($state['snapshot'] ?? null) ? $state['snapshot'] : null;
    $lastRunAt = isset($state['lastRunAt']) ? strtotime((string) $state['lastRunAt']) : false;
    $intervalSeconds = $plan === 'growth' ? 20 * 3600 : 6.5 * 86400;

    if (!$flags['force'] && !$flags['summary']
        && $lastRunAt !== false && ($nowTs - $lastRunAt) < $intervalSeconds) {
        monitorLog("Skip {$domain} ({$plan}): checked recently");
        continue;
    }
    if (!monitorValidDomain($domain)) {
        monitorLog("Skip invalid domain: {$domain}");
        continue;
    }
    if (!monitorHostIsPublic($domain)) {
        monitorLog("Skip {$domain}: does not resolve to a public address");
        // Still alert the owner once per day: a watched domain vanishing
        // from DNS is exactly what monitoring is for.
        $alertKey = 'dns-unresolved-' . gmdate('Y-m-d');
        $sentKeys = is_array($state['lastAlertKeys'] ?? null) ? $state['lastAlertKeys'] : [];
        if (!in_array($alertKey, $sentKeys, true)) {
            $sent = monitorSendEmail(
                $email,
                '[Comply OS] ' . $domain . ': site unreachable',
                "Hello,\n\n{$domain} no longer resolves to a public address, so we could not check it.\n"
                . "If this was planned, no action is needed. Otherwise check your DNS and hosting.\n\n"
                . 'See your latest report: ' . MONITOR_SITE . "\n\n— Comply OS monitoring\n",
                $dryRun
            );
            if ($sent && !$dryRun) {
                $sentKeys[] = $alertKey;
                $state['lastAlertKeys'] = array_slice($sentKeys, -100);
                $snapshots[$key] = $state;
            }
        }
        continue;
    }

    $now = [
        'checkedAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
        'tls' => monitorCheckTls($domain),
        'dns' => monitorCheckDns($domain),
        'http' => monitorCheckHeaders($domain),
    ];

    $alerts = monitorBuildAlerts($domain, $prevSnapshot, $now);
    $sentKeys = is_array($state['lastAlertKeys'] ?? null) ? $state['lastAlertKeys'] : [];
    $newAlerts = array_values(array_filter(
        $alerts,
        static fn(array $a): bool => !in_array($a['key'], $sentKeys, true)
    ));

    $emailsSent = 0;
    if ($newAlerts !== []) {
        $subject = '[Comply OS] ' . $domain . ': ' . $newAlerts[0]['title']
            . (count($newAlerts) > 1 ? ' (+' . (count($newAlerts) - 1) . ' more)' : '');
        $body = "Hello,\n\nComply OS monitoring found "
            . (count($newAlerts) === 1 ? 'an issue' : count($newAlerts) . ' issues')
            . " with {$domain}:\n";
        foreach ($newAlerts as $alert) {
            $body .= "\n• " . ucfirst($alert['title']) . "\n  "
                . str_replace("\n", "\n  ", $alert['detail'])
                . "\n  Fix: " . $alert['fix'] . "\n";
        }
        $body .= "\nFull report and exact fixes: " . MONITOR_SITE . "\n"
            . "\nYou are receiving this because {$domain} is on your Comply OS "
            . ucfirst($plan) . " plan. Manage your subscription from your account page.\n"
            . "\n— Comply OS monitoring\n";
        if (monitorSendEmail($email, $subject, $body, $dryRun)) {
            $emailsSent++;
            foreach ($newAlerts as $alert) {
                $sentKeys[] = $alert['key'];
            }
        } else {
            monitorLog("Email failed for {$email} ({$domain})");
        }
    }

    // Monthly summary: explicit --summary, or first check of a new month
    // for a domain we have summarised before.
    $lastSummaryMonth = (string) ($state['lastSummaryMonth'] ?? '');
    $summaryDue = $flags['summary']
        || ($lastSummaryMonth !== '' && $lastSummaryMonth !== $currentMonth);
    if ($summaryDue) {
        $issues = monitorCurrentIssues($now);
        $subject = '[Comply OS] ' . $domain . ': monthly summary — '
            . ($issues === [] ? 'nothing needs attention' : count($issues) . ' item(s) to review');
        $body = "Hello,\n\nMonthly Comply OS summary for {$domain}:\n\n";
        if ($issues === []) {
            $body .= "Nothing needs attention. Certificate, email DNS and security headers all look healthy.\n";
        } else {
            foreach ($issues as $issue) {
                $body .= '• ' . $issue . "\n";
            }
            $body .= "\nExact fixes: " . MONITOR_SITE . "\n";
        }
        if ($now['tls']['expiresAt'] !== null) {
            $body .= "\nCertificate expires: " . $now['tls']['expiresAt']
                . ' (' . $now['tls']['daysRemaining'] . " days)\n";
        }
        $body .= "\n— Comply OS monitoring\n";
        if (monitorSendEmail($email, $subject, $body, $dryRun)) {
            $emailsSent++;
            $state['lastSummaryMonth'] = $currentMonth;
        }
    } elseif ($lastSummaryMonth === '') {
        // First ever check: start the monthly clock without a summary
        // email on day one (the alert email, if any, already went out).
        $state['lastSummaryMonth'] = $currentMonth;
    }

    monitorLog("Checked {$domain} ({$plan}) for {$email}: "
        . count($newAlerts) . ' new alert(s), ' . $emailsSent . ' email(s)');

    if (!$dryRun) {
        $state['lastRunAt'] = gmdate('Y-m-d\TH:i:s.000\Z');
        $state['lastAlertKeys'] = array_slice(array_values(array_unique($sentKeys)), -100);
        $state['snapshot'] = $now;
        $snapshots[$key] = $state;
        complyBillingAppend('comply_os_monitor_log.jsonl', [
            'runAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
            'email' => $email,
            'domain' => $domain,
            'plan' => $plan,
            'alerts' => array_map(static fn(array $a): string => $a['key'], $newAlerts),
            'emailsSent' => $emailsSent,
            'tlsDaysRemaining' => $now['tls']['daysRemaining'],
            'reachable' => $now['http']['reachable'],
        ]);
    }
}

if (!$dryRun && $snapshotPath !== null) {
    $tmp = $snapshotPath . '.tmp-' . bin2hex(random_bytes(4));
    $json = json_encode($snapshots, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    if ($json !== false && @file_put_contents($tmp, $json, LOCK_EX) !== false) {
        @chmod($tmp, 0600);
        @rename($tmp, $snapshotPath);
    } else {
        @unlink($tmp);
        fwrite(STDERR, "Warning: could not save monitor snapshots\n");
    }
}

monitorLog('Done.');
