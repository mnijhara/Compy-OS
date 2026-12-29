<?php
declare(strict_types=1);

/**
 * Comply OS — Passive Same-Origin Website Audit Collector
 * Strictly read-only: performs HEAD (or capped 2KB GET fallback), TLS handshake
 * inspection, and capped reads of /.well-known/security.txt and /robots.txt.
 *
 * Security controls:
 *  - POST JSON only, same-origin check, hashed per-IP rate limit (20 / 5 min)
 *  - Strict http/https scheme & port 80/443 allowlist; no credentials or raw IPs
 *  - Full DNS + public-IP validation (blocks RFC1918, loopback, link-local
 *    169.254.0.0/16, CGNAT 100.64.0.0/10, IPv6 ULA/LLA, mapped private IPv4)
 *  - Manual redirect following (max 5 hops) with IP pinning via CURLOPT_RESOLVE
 *  - Zero target data stored or logged to disk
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
    respondJson(405, ['error' => 'Method not allowed. Use POST with JSON { "url": "https://..." }.']);
}

// Same-origin guard (when browser sends Origin header)
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $originHost = strtolower((string) parse_url($origin, PHP_URL_HOST));
    $serverHost = strtolower((string) preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
    $allowedHosts = array_filter([$serverHost, 'complyos.online', 'www.complyos.online']);
    if (!in_array($originHost, $allowedHosts, true)) {
        respondJson(403, ['error' => 'Cross-origin requests are not permitted.']);
    }
}

// Lightweight per-IP rate limit using hashed IP (20 requests per 5 minutes)
function checkRateLimit(): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $dir = rtrim(sys_get_temp_dir(), '/\\') . '/comply_os_rl';
    if (!@is_dir($dir) && !@mkdir($dir, 0700, true)) {
        return; // Fail open if shared host blocks temp writes
    }
    $key = hash('sha256', 'comply_os:' . $ip);
    $file = $dir . '/' . $key . '.json';
    $now = time();
    $window = 300;
    $limit = 20;

    $hits = [];
    if (@is_file($file)) {
        $raw = @file_get_contents($file);
        if (is_string($raw)) {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                $hits = array_values(array_filter($decoded, static fn($t): bool => is_int($t) && ($now - $t) < $window));
            }
        }
    }
    if (count($hits) >= $limit) {
        header('Retry-After: 60');
        respondJson(429, ['error' => 'Rate limit reached (20 audits per 5 minutes). Please wait a moment and try again.']);
    }
    $hits[] = $now;
    @file_put_contents($file, json_encode($hits), LOCK_EX);
}

checkRateLimit();

// Read capped JSON body
$rawBody = file_get_contents('php://input', false, null, 0, 2048);
if ($rawBody === false || trim($rawBody) === '') {
    respondJson(400, ['error' => 'Request body must be JSON: { "url": "https://example.com" }.']);
}
$input = json_decode($rawBody, true);
if (!is_array($input) || !isset($input['url']) || !is_string($input['url'])) {
    respondJson(400, ['error' => 'Missing or invalid "url" field.']);
}

function isPublicIp(string $ip): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return false;
    }
    // Check IPv4 extra special ranges (CGNAT 100.64.0.0/10, 0.0.0.0/8, 169.254.0.0/16)
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $long = ip2long($ip);
        if ($long === false) return false;
        $u = sprintf('%u', $long);
        $num = (int) $u;
        // 0.0.0.0/8
        if (($num & 0xFF000000) === 0x00000000) return false;
        // 100.64.0.0/10 (Carrier-Grade NAT)
        if (($num & 0xFFC00000) === 0x64400000) return false;
        // 169.254.0.0/16 (Link-local / cloud metadata)
        if (($num & 0xFFFF0000) === 0xA9FE0000) return false;
        // 192.0.0.0/24, 198.18.0.0/15, 224.0.0.0/4+
        if (($num & 0xFFFFFF00) === 0xC0000000) return false;
        if (($num & 0xFFFE0000) === 0xC6120000) return false;
        if (($num & 0xF0000000) === 0xE0000000) return false;
        return true;
    }
    // Check IPv6 special ranges (loopback, ULA fc00::/7, link-local fe80::/10, IPv4-mapped)
    $packed = @inet_pton($ip);
    if ($packed === false || strlen($packed) !== 16) return false;
    $hex = bin2hex($packed);
    if (str_starts_with($hex, '00000000000000000000ffff')) {
        $v4 = inet_ntop(substr($packed, 12, 4));
        return is_string($v4) && isPublicIp($v4);
    }
    $firstByte = ord($packed[0]);
    $secondByte = ord($packed[1]);
    if ($firstByte === 0xFC || $firstByte === 0xFD) return false; // fc00::/7
    if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) return false; // fe80::/10
    if ($firstByte === 0xFF) return false; // multicast
    return true;
}

/**
 * Validate URL syntax and resolve strictly to a public IP to prevent SSRF & DNS rebinding.
 * @return array{url:string,scheme:string,host:string,port:int,path:string,ip:string}
 */
function validateAndResolveUrl(string $raw): array {
    $trimmed = trim($raw);
    if ($trimmed === '' || strlen($trimmed) > 512) {
        respondJson(400, ['error' => 'Enter a valid public website URL.']);
    }
    if (!preg_match('#^https?://#i', $trimmed)) {
        $trimmed = 'https://' . $trimmed;
    }
    $parts = parse_url($trimmed);
    if (!is_array($parts)) {
        respondJson(400, ['error' => 'Invalid URL syntax.']);
    }
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') {
        respondJson(400, ['error' => 'Only http:// and https:// URLs are supported.']);
    }
    if (isset($parts['user']) || isset($parts['pass'])) {
        respondJson(400, ['error' => 'URLs with embedded credentials are not allowed.']);
    }
    $host = strtolower(rtrim((string) ($parts['host'] ?? ''), '.'));
    if ($host === '' || !str_contains($host, '.')) {
        respondJson(400, ['error' => 'Enter a valid public domain name (e.g. https://example.com).']);
    }
    if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
        respondJson(400, ['error' => 'Direct IP addresses are blocked. Enter a public domain name.']);
    }
    if (
        $host === 'localhost' ||
        str_ends_with($host, '.localhost') ||
        str_ends_with($host, '.local') ||
        str_ends_with($host, '.internal') ||
        str_ends_with($host, '.lan') ||
        str_ends_with($host, '.arpa')
    ) {
        respondJson(400, ['error' => 'Private or internal hostnames cannot be audited remotely. Use the local CLI collector instead.']);
    }
    $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
    if ($port !== 80 && $port !== 443) {
        respondJson(400, ['error' => 'Only standard web ports (80 and 443) are allowed.']);
    }
    $path = ($parts['path'] ?? '/') ?: '/';
    if (!str_starts_with($path, '/')) {
        $path = '/' . $path;
    }
    $query = isset($parts['query']) ? '?' . $parts['query'] : '';

    // Resolve all A and AAAA records and verify EVERY IP is public
    $ips = [];
    $aRecords = @dns_get_record($host, DNS_A);
    if (is_array($aRecords)) {
        foreach ($aRecords as $r) {
            if (isset($r['ip']) && is_string($r['ip'])) $ips[] = $r['ip'];
        }
    }
    $aaaaRecords = @dns_get_record($host, DNS_AAAA);
    if (is_array($aaaaRecords)) {
        foreach ($aaaaRecords as $r) {
            if (isset($r['ipv6']) && is_string($r['ipv6'])) $ips[] = $r['ipv6'];
        }
    }
    if (count($ips) === 0) {
        $fallback = gethostbynamel($host);
        if (is_array($fallback)) $ips = $fallback;
    }
    if (count($ips) === 0) {
        respondJson(422, ['error' => "Could not resolve DNS records for {$host}."]);
    }
    foreach ($ips as $ip) {
        if (!isPublicIp($ip)) {
            respondJson(403, ['error' => 'Target domain resolves to a private or reserved IP address and is blocked for security.']);
        }
    }

    // Prefer IPv4 for broad cURL/TLS compatibility on shared hosting
    $selectedIp = $ips[0];
    foreach ($ips as $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $selectedIp = $ip;
            break;
        }
    }

    $canonicalUrl = $scheme . '://' . $host . (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80) ? '' : ':' . $port) . $path . $query;
    return [
        'url' => $canonicalUrl,
        'scheme' => $scheme,
        'host' => $host,
        'port' => $port,
        'path' => $path,
        'ip' => $selectedIp,
    ];
}

function resolveRedirectUrl(string $baseUrl, string $location): string {
    $loc = trim($location);
    if (preg_match('#^https?://#i', $loc)) return $loc;
    $base = parse_url($baseUrl);
    $scheme = $base['scheme'] ?? 'https';
    $host = $base['host'] ?? '';
    if (str_starts_with($loc, '//')) return $scheme . ':' . $loc;
    if (str_starts_with($loc, '/')) return $scheme . '://' . $host . $loc;
    return $scheme . '://' . $host . '/' . ltrim($loc, '/');
}

/**
 * Perform a single pinned, redirect-disabled HTTP probe.
 * @return array{ok:bool,status:int,rawBlock:string,location:string,error:string}
 */
function singleHopFetch(array $target, bool $headOnly = true, int $maxBytes = 0): array {
    $ch = curl_init($target['url']);
    if ($ch === false) {
        return ['ok' => false, 'status' => 0, 'rawBlock' => '', 'location' => '', 'error' => 'cURL unavailable'];
    }
    $resolveEntry = sprintf('%s:%d:%s', $target['host'], $target['port'], str_contains($target['ip'], ':') ? '[' . $target['ip'] . ']' : $target['ip']);
    $headers = [];
    $statusLine = '';
    $location = '';
    $body = '';

    curl_setopt_array($ch, [
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_TIMEOUT => 7,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_RESOLVE => [$resolveEntry],
        CURLOPT_USERAGENT => 'ComplyOS-PassiveAuditor/1.7 (+https://complyos.online)',
        CURLOPT_HTTPHEADER => ['Accept: text/html,text/plain,*/*;q=0.5'],
        CURLOPT_NOBODY => $headOnly,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$headers, &$statusLine, &$location): int {
            $len = strlen($line);
            $trimmed = trim($line);
            if ($trimmed === '') return $len;
            if (preg_match('#^HTTP/\d(?:\.\d)?\s+\d{3}#i', $trimmed)) {
                $statusLine = $trimmed;
                $headers = [];
                $location = '';
                return $len;
            }
            // Strip sensitive cookie values just in case — keep flags for audit!
            if (stripos($trimmed, 'set-cookie:') === 0) {
                $trimmed = preg_replace('/^(set-cookie:\s*[^=;\s]+=)([^;]*)/i', '$1[redacted]', $trimmed) ?? $trimmed;
            }
            $headers[] = $trimmed;
            if (stripos($trimmed, 'location:') === 0) {
                $location = trim(substr($trimmed, 9));
            }
            return $len;
        },
        CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body, $maxBytes): int {
            if ($maxBytes <= 0) return 0; // Abort body immediately
            $remaining = $maxBytes - strlen($body);
            if ($remaining <= 0) return 0;
            $body .= substr($chunk, 0, $remaining);
            return strlen($chunk);
        },
    ]);

    curl_exec($ch);
    $errno = curl_errno($ch);
    $errMsg = curl_error($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    // errno 23 (WRITE_ERROR) is expected when WRITEFUNCTION stops early at cap
    if ($errno !== 0 && $errno !== 23) {
        return ['ok' => false, 'status' => $status, 'rawBlock' => '', 'location' => '', 'error' => $errMsg];
    }
    $block = $statusLine !== '' ? $statusLine . "\n" . implode("\n", $headers) : implode("\n", $headers);
    return [
        'ok' => $status > 0,
        'status' => $status,
        'rawBlock' => $block,
        'location' => $location,
        'body' => $body,
        'error' => '',
    ];
}

function inspectTls(string $host, string $ip, int $port): array {
    $endpoint = str_contains($ip, ':') ? "ssl://[{$ip}]:{$port}" : "ssl://{$ip}:{$port}";
    $verifyCtx = stream_context_create([
        'ssl' => [
            'peer_name' => $host,
            'SNI_enabled' => true,
            'verify_peer' => true,
            'verify_peer_name' => true,
            'capture_peer_cert' => true,
        ],
    ]);
    $errno = 0;
    $errstr = '';
    $certValid = true;
    $certError = '';
    $socket = @stream_socket_client($endpoint, $errno, $errstr, 4, STREAM_CLIENT_CONNECT, $verifyCtx);
    if (!$socket) {
        $certValid = false;
        $certError = trim($errstr) !== '' ? trim($errstr) : 'TLS certificate verification failed';
        $unverifiedCtx = stream_context_create([
            'ssl' => [
                'peer_name' => $host,
                'SNI_enabled' => true,
                'verify_peer' => false,
                'verify_peer_name' => false,
                'capture_peer_cert' => true,
            ],
        ]);
        $socket = @stream_socket_client($endpoint, $errno, $errstr, 4, STREAM_CLIENT_CONNECT, $unverifiedCtx);
        if (!$socket) {
            return [
                'protocol' => '',
                'daysRemaining' => null,
                'certValid' => false,
                'certError' => $certError,
                'issuer' => '',
            ];
        }
    }
    $meta = stream_get_meta_data($socket);
    $protocol = is_array($meta['crypto'] ?? null) ? (string) ($meta['crypto']['protocol'] ?? '') : '';
    $opts = stream_context_get_params($socket);
    $daysRemaining = null;
    $issuer = '';
    if (isset($opts['options']['ssl']['peer_certificate'])) {
        $cert = @openssl_x509_parse($opts['options']['ssl']['peer_certificate']);
        if (is_array($cert)) {
            if (isset($cert['validTo_time_t'])) {
                $daysRemaining = (int) floor(((int) $cert['validTo_time_t'] - time()) / 86400);
            }
            if (isset($cert['issuer']) && is_array($cert['issuer'])) {
                $issuer = (string) ($cert['issuer']['O'] ?? $cert['issuer']['CN'] ?? '');
            }
        }
    }
    @fclose($socket);
    return [
        'protocol' => $protocol,
        'daysRemaining' => $daysRemaining,
        'certValid' => $certValid,
        'certError' => $certError,
        'issuer' => $issuer,
    ];
}

// Execute passive multi-hop header audit
$startTime = microtime(true);
$currentUrl = $input['url'];
$blocks = [];
$finalTarget = null;
$lastError = '';

for ($hop = 0; $hop < 5; $hop++) {
    if ((microtime(true) - $startTime) > 12.0) break;
    $target = validateAndResolveUrl($currentUrl);
    $finalTarget = $target;

    $resp = singleHopFetch($target, true, 0);
    // Fallback to capped GET if origin blocks HEAD (403/405/501) or returns no status
    if (!$resp['ok'] || in_array($resp['status'], [403, 405, 501], true)) {
        $getResp = singleHopFetch($target, false, 2048);
        if ($getResp['ok']) {
            $resp = $getResp;
        }
    }
    if (!$resp['ok']) {
        $lastError = $resp['error'] ?: 'Connection failed';
        break;
    }
    if ($resp['rawBlock'] !== '') {
        $blocks[] = $resp['rawBlock'];
    }
    if ($resp['status'] >= 300 && $resp['status'] < 400 && $resp['location'] !== '') {
        $currentUrl = resolveRedirectUrl($target['url'], $resp['location']);
        continue;
    }
    break;
}

if (count($blocks) === 0 || $finalTarget === null) {
    respondJson(502, [
        'error' => 'Could not fetch headers from the target website' . ($lastError !== '' ? " ({$lastError})" : '') . '. It may be unreachable or blocking automated requests.',
    ]);
}

$tlsInfo = $finalTarget['scheme'] === 'https'
    ? inspectTls($finalTarget['host'], $finalTarget['ip'], $finalTarget['port'])
    : ['protocol' => '', 'daysRemaining' => null, 'certValid' => null, 'certError' => '', 'issuer' => ''];

$finalOrigin = $finalTarget['scheme'] . '://' . $finalTarget['host'];
$securityTxt = '';
$robotsTxt = '';

if ((microtime(true) - $startTime) <= 10.0) {
    $secTarget = validateAndResolveUrl($finalOrigin . '/.well-known/security.txt');
    $secResp = singleHopFetch($secTarget, false, 8192);
    if ($secResp['ok'] && $secResp['status'] >= 200 && $secResp['status'] < 300 && isset($secResp['body'])) {
        if (stripos($secResp['body'], 'Contact:') !== false || stripos($secResp['body'], 'Expires:') !== false) {
            $securityTxt = substr($secResp['body'], 0, 8192);
        }
    }
}

if ((microtime(true) - $startTime) <= 11.0) {
    $robTarget = validateAndResolveUrl($finalOrigin . '/robots.txt');
    $robResp = singleHopFetch($robTarget, false, 8192);
    if ($robResp['ok'] && $robResp['status'] >= 200 && $robResp['status'] < 300 && isset($robResp['body'])) {
        if (stripos($robResp['body'], 'user-agent:') !== false || stripos($robResp['body'], 'disallow:') !== false) {
            $robotsTxt = substr($robResp['body'], 0, 8192);
        }
    }
}

function extractRegistrableDomain(string $host): string {
    $parts = explode('.', strtolower(trim($host, '.')));
    $count = count($parts);
    if ($count <= 2) return implode('.', $parts);
    $lastTwo = $parts[$count - 2] . '.' . $parts[$count - 1];
    $multiPartTlds = [
        'co.in', 'org.in', 'ac.in', 'edu.in', 'gov.in', 'net.in', 'res.in', 'bank.in', 'fin.in', 'gen.in', 'firm.in',
        'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk',
        'com.au', 'org.au', 'edu.au', 'net.au',
        'co.jp', 'co.nz', 'com.sg', 'com.br', 'co.za',
    ];
    if ($count >= 3 && in_array($lastTwo, $multiPartTlds, true)) {
        return $parts[$count - 3] . '.' . $lastTwo;
    }
    return $lastTwo;
}

/**
 * Query public DNS records via authoritative DNS-over-HTTPS (Google primary, Cloudflare fallback)
 * to avoid stale/dropped TXT or MX answers from shared-hosting local stub resolvers.
 * @return array{ok:bool,values:string[],source:string}
 */
function queryDohTxtOrRecords(string $name, string $type, int $typeId): array {
    $endpoints = [
        ['source' => 'doh-google', 'url' => 'https://dns.google/resolve?name=' . rawurlencode($name) . '&type=' . rawurlencode($type)],
        ['source' => 'doh-cloudflare', 'url' => 'https://cloudflare-dns.com/dns-query?name=' . rawurlencode($name) . '&type=' . rawurlencode($type)],
    ];
    foreach ($endpoints as $ep) {
        $ch = curl_init($ep['url']);
        if ($ch === false) continue;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 3,
            CURLOPT_HTTPHEADER => ['Accept: application/dns-json'],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $raw = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        if (!is_string($raw) || $code !== 200) continue;
        $json = json_decode($raw, true);
        if (!is_array($json) || !isset($json['Status'])) continue;
        $values = [];
        if (isset($json['Answer']) && is_array($json['Answer'])) {
            foreach ($json['Answer'] as $ans) {
                if (!is_array($ans) || (int) ($ans['type'] ?? 0) !== $typeId) continue;
                $data = (string) ($ans['data'] ?? '');
                if ($data === '') continue;
                if ($type === 'TXT') {
                    // Join split quoted TXT character-strings: "part1" "part2" -> part1part2
                    if (preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $data, $m) && count($m[1]) > 0) {
                        $joined = '';
                        foreach ($m[1] as $seg) {
                            $joined .= stripcslashes($seg);
                        }
                        $values[] = trim($joined);
                    } else {
                        $values[] = trim($data, " \t\n\r\0\x0B\"");
                    }
                } else {
                    $values[] = trim($data);
                }
            }
        }
        return ['ok' => true, 'values' => $values, 'source' => $ep['source']];
    }
    return ['ok' => false, 'values' => [], 'source' => 'none'];
}

/**
 * Passive public DNS inspection for email spoofing defense & certificate authority controls.
 * Queries public TXT/DMARC/MX/CAA/DKIM records only; zero target data stored or logged.
 * @return array{domain:string,spf:string[],dmarc:string[],caa:string[],dkimSelectorsFound:string[],mxCount:int,dnsSource:string}
 */
function inspectEmailDns(string $host): array {
    $domain = extractRegistrableDomain($host);
    $spf = [];
    $dmarc = [];
    $caa = [];
    $dkimFound = [];
    $mxCount = 0;
    $sourceUsed = 'system';

    // 1. TXT (SPF)
    $txtRes = queryDohTxtOrRecords($domain, 'TXT', 16);
    if ($txtRes['ok']) {
        $sourceUsed = $txtRes['source'];
        foreach ($txtRes['values'] as $txt) {
            if ($txt !== '' && stripos($txt, 'v=spf1') === 0) {
                $spf[] = $txt;
            }
        }
    } else {
        $txtRecords = @dns_get_record($domain, DNS_TXT);
        if (is_array($txtRecords)) {
            foreach ($txtRecords as $rec) {
                $txt = '';
                if (isset($rec['entries']) && is_array($rec['entries'])) {
                    $txt = trim(implode('', $rec['entries']));
                } elseif (isset($rec['txt'])) {
                    $txt = trim((string) $rec['txt']);
                }
                if ($txt !== '' && stripos($txt, 'v=spf1') === 0) {
                    $spf[] = $txt;
                }
            }
        }
    }

    // 2. _dmarc TXT
    $dmRes = queryDohTxtOrRecords('_dmarc.' . $domain, 'TXT', 16);
    if ($dmRes['ok']) {
        foreach ($dmRes['values'] as $txt) {
            if ($txt !== '' && stripos($txt, 'v=DMARC1') === 0) {
                $dmarc[] = $txt;
            }
        }
    } else {
        $dmarcRecords = @dns_get_record('_dmarc.' . $domain, DNS_TXT);
        if (is_array($dmarcRecords)) {
            foreach ($dmarcRecords as $rec) {
                $txt = '';
                if (isset($rec['entries']) && is_array($rec['entries'])) {
                    $txt = trim(implode('', $rec['entries']));
                } elseif (isset($rec['txt'])) {
                    $txt = trim((string) $rec['txt']);
                }
                if ($txt !== '' && stripos($txt, 'v=DMARC1') === 0) {
                    $dmarc[] = $txt;
                }
            }
        }
    }

    // 3. MX count (note RFC 7505 null MX "0 ." counts as NO mail!)
    $mxRes = queryDohTxtOrRecords($domain, 'MX', 15);
    if ($mxRes['ok']) {
        $realMx = array_filter($mxRes['values'], static fn(string $v): bool => !preg_match('/^\d+\s+\.?$/', trim($v)));
        $mxCount = count($realMx);
    } else {
        $mxRecords = @dns_get_record($domain, DNS_MX);
        if (is_array($mxRecords)) {
            $realMx = array_filter($mxRecords, static function ($r): bool {
                $t = trim((string) ($r['target'] ?? ''));
                return $t !== '' && $t !== '.';
            });
            $mxCount = count($realMx);
        }
    }

    // 4. CAA records
    $caaRes = queryDohTxtOrRecords($domain, 'CAA', 257);
    if ($caaRes['ok']) {
        $caa = $caaRes['values'];
    } elseif (defined('DNS_CAA')) {
        $caaRecords = @dns_get_record($domain, DNS_CAA);
        if (is_array($caaRecords)) {
            foreach ($caaRecords as $rec) {
                $tag = (string) ($rec['tag'] ?? '');
                $val = (string) ($rec['value'] ?? '');
                if ($tag !== '' && $val !== '') {
                    $caa[] = trim($tag . ' ' . $val);
                }
            }
        }
    }

    // 5. Common DKIM selectors (best-effort hint; orgs may also use custom selectors)
    $selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'zoho'];
    $deadline = microtime(true) + 2.5;
    foreach ($selectors as $sel) {
        if (microtime(true) > $deadline) break;
        $dkimName = $sel . '._domainkey.' . $domain;
        $dkimRes = queryDohTxtOrRecords($dkimName, 'TXT', 16);
        $records = $dkimRes['ok'] ? $dkimRes['values'] : [];
        if (!$dkimRes['ok']) {
            $sys = @dns_get_record($dkimName, DNS_TXT);
            if (is_array($sys)) {
                foreach ($sys as $rec) {
                    $records[] = trim((string) ($rec['txt'] ?? ''));
                }
            }
        }
        foreach ($records as $txt) {
            if ($txt !== '' && (stripos($txt, 'v=DKIM1') !== false || stripos($txt, 'p=') !== false)) {
                $dkimFound[] = $sel;
                break;
            }
        }
    }

    return [
        'domain' => $domain,
        'spf' => array_values(array_unique($spf)),
        'dmarc' => array_values(array_unique($dmarc)),
        'caa' => array_values(array_unique($caa)),
        'dkimSelectorsFound' => array_values(array_unique($dkimFound)),
        'mxCount' => $mxCount,
        'dnsSource' => $sourceUsed,
    ];
}

/**
 * Passive read-only HEAD check for commonly forgotten sensitive paths.
 * Returns HTTP status codes only (200/401/403); zero response bodies stored.
 * @return array<int, array{path:string,status:int}>
 */
function inspectExposedPaths(string $origin, float $startTime): array {
    $candidates = ['/.env', '/.git/HEAD', '/phpinfo.php', '/wp-login.php', '/admin/'];
    $found = [];
    // Canary prevents false positives on SPAs/CDNs that return HTTP 200 for every unknown path
    $canaryTarget = validateAndResolveUrl($origin . '/__comply_nonexistent_canary_9f3a');
    $canaryResp = singleHopFetch($canaryTarget, true, 0);
    $spaCatchAll = $canaryResp['ok'] && $canaryResp['status'] === 200;

    foreach ($candidates as $path) {
        if ((microtime(true) - $startTime) > 13.5) break;
        $target = validateAndResolveUrl($origin . $path);
        $resp = singleHopFetch($target, true, 0);
        if (!$resp['ok']) continue;
        if ($resp['status'] === 401 || ($resp['status'] === 200 && !$spaCatchAll)) {
            $found[] = ['path' => $path, 'status' => $resp['status']];
        }
    }
    return $found;
}

/**
 * When auditing an HTTPS origin, check whether plaintext http:// redirects to https://.
 * Returns true (redirects to https), false (serves plaintext 200 without redirect), or null (unreachable/other).
 */
function inspectHttpToHttpsRedirect(string $host, string $ip, float $startTime): ?bool {
    if ((microtime(true) - $startTime) > 14.0) return null;
    $target = ['url' => 'http://' . $host . '/', 'host' => $host, 'port' => 80, 'ip' => $ip];
    $resp = singleHopFetch($target, true, 0);
    if (!$resp['ok']) return null;
    if ($resp['status'] >= 300 && $resp['status'] < 400 && stripos($resp['location'], 'https://') === 0) {
        return true;
    }
    if ($resp['status'] === 200) {
        return false;
    }
    return null;
}


/**
 * Subdomain discovery via certificate transparency (crt.sh).
 * Fixed host only (SSRF-safe); domain is the already-validated registrable
 * domain. Fail-soft: any error returns an empty array.
 * @return string[] up to 50 validated subdomains, sorted
 */
function discoverSubdomains(string $host): array {
    try {
        $domain = extractRegistrableDomain($host);
        $url = 'https://crt.sh/?q=' . rawurlencode('%.' . $domain) . '&output=json';
        $ch = curl_init($url);
        if ($ch === false) return [];
        $body = '';
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_USERAGENT => 'ComplyOS-PassiveAuditor/1.7 (+https://complyos.online)',
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body): int {
                if (strlen($body) > 2097152) return 0; // cap 2MB
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        if ($code !== 200 || $body === '') return [];
        $rows = json_decode($body, true);
        if (!is_array($rows)) return [];
        $found = [];
        foreach ($rows as $row) {
            if (!is_array($row)) continue;
            $names = [];
            if (isset($row['name_value']) && is_string($row['name_value'])) {
                $names = preg_split('/\s+/', $row['name_value']) ?: [];
            }
            if (isset($row['common_name']) && is_string($row['common_name'])) {
                $names[] = $row['common_name'];
            }
            foreach ($names as $name) {
                $name = strtolower(rtrim(trim($name), '.'));
                if (str_starts_with($name, '*.')) $name = substr($name, 2);
                if ($name === '' || $name === $domain) continue;
                if (!str_ends_with($name, '.' . $domain)) continue;
                if (!preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/', $name)) continue;
                $found[$name] = true;
                if (count($found) >= 50) break 2;
            }
        }
        $list = array_keys($found);
        sort($list, SORT_STRING);
        return array_slice($list, 0, 50);
    } catch (Throwable) {
        return [];
    }
}

/**
 * Cookie deep review from (already value-redacted) Set-Cookie headers.
 * @param string[] $blocks raw header blocks
 * @return array<int, array{name:string,missing:string[],secure:bool,httpOnly:bool,sameSite:?string}>
 */
function reviewCookies(array $blocks): array {
    $findings = [];
    $seen = [];
    foreach ($blocks as $block) {
        foreach (preg_split('/\r?\n/', $block) ?: [] as $line) {
            if (stripos($line, 'set-cookie:') !== 0) continue;
            $value = trim(substr($line, strlen('set-cookie:')));
            $parts = array_map('trim', explode(';', $value));
            $first = $parts[0] ?? '';
            $eq = strpos($first, '=');
            $name = $eq === false ? $first : trim(substr($first, 0, $eq));
            if ($name === '' || isset($seen[strtolower($name)])) continue;
            $seen[strtolower($name)] = true;
            $secure = false;
            $httpOnly = false;
            $sameSite = null;
            foreach (array_slice($parts, 1) as $attr) {
                $lower = strtolower($attr);
                if ($lower === 'secure') $secure = true;
                elseif ($lower === 'httponly') $httpOnly = true;
                elseif (str_starts_with($lower, 'samesite=')) $sameSite = trim(substr($attr, strlen('samesite=')));
            }
            $missing = [];
            if (!$secure) $missing[] = 'Secure';
            if (!$httpOnly) $missing[] = 'HttpOnly';
            if ($sameSite === null || $sameSite === '') $missing[] = 'SameSite';
            if (count($missing) > 0) {
                $findings[] = [
                    'name' => $name,
                    'missing' => $missing,
                    'secure' => $secure,
                    'httpOnly' => $httpOnly,
                    'sameSite' => $sameSite,
                ];
            }
        }
    }
    return $findings;
}

/**
 * CSP deep review of the last Content-Security-Policy header seen.
 * @param string[] $blocks raw header blocks
 * @return array<int, array{issue:string,directive:?string,detail:string}>
 */
function reviewCsp(array $blocks): array {
    $csp = null;
    foreach ($blocks as $block) {
        foreach (preg_split('/\r?\n/', $block) ?: [] as $line) {
            if (stripos($line, 'content-security-policy:') === 0) {
                $csp = trim(substr($line, strlen('content-security-policy:')));
            }
        }
    }
    if ($csp === null || $csp === '') {
        return [['issue' => 'missing-csp', 'directive' => null, 'detail' => 'No Content-Security-Policy header']];
    }
    $directives = [];
    foreach (explode(';', $csp) as $part) {
        $tokens = preg_split('/\s+/', trim($part)) ?: [];
        if (count($tokens) === 0 || $tokens[0] === '') continue;
        $directives[strtolower($tokens[0])] = array_slice($tokens, 1);
    }
    $findings = [];
    foreach ($directives as $directive => $sources) {
        foreach ($sources as $source) {
            $lower = strtolower($source);
            if ($lower === "'unsafe-inline'") {
                $findings[] = ['issue' => 'unsafe-inline', 'directive' => $directive, 'detail' => "{$directive} allows 'unsafe-inline'"];
            } elseif ($lower === "'unsafe-eval'") {
                $findings[] = ['issue' => 'unsafe-eval', 'directive' => $directive, 'detail' => "{$directive} allows 'unsafe-eval'"];
            } elseif ($source === '*') {
                $findings[] = ['issue' => 'wildcard-source', 'directive' => $directive, 'detail' => "{$directive} allows wildcard * sources"];
            }
        }
    }
    foreach (['default-src', 'object-src', 'base-uri', 'frame-ancestors'] as $required) {
        if (!isset($directives[$required])) {
            $findings[] = ['issue' => 'missing-directive', 'directive' => $required, 'detail' => "Missing {$required} directive"];
        }
    }
    return $findings;
}

$dnsInfo = inspectEmailDns($finalTarget['host']);
$exposedPaths = inspectExposedPaths($finalOrigin, $startTime);
$httpRedirectsToHttps = $finalTarget['scheme'] === 'https'
    ? inspectHttpToHttpsRedirect($finalTarget['host'], $finalTarget['ip'], $startTime)
    : null;
$subdomains = discoverSubdomains($finalTarget['host']);
$cookieFindings = reviewCookies($blocks);
$cspFindings = reviewCsp($blocks);

respondJson(200, [
    'tool' => 'Comply OS Website Audit',
    'mode' => 'server-passive',
    'targetUrl' => $finalOrigin,
    'checkedAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
    'rawHeaders' => implode("\n\n", $blocks),
    'tlsProtocol' => $tlsInfo['protocol'],
    'tlsDaysRemaining' => $tlsInfo['daysRemaining'],
    'tlsCertValid' => $tlsInfo['certValid'],
    'tlsCertError' => $tlsInfo['certError'],
    'tlsIssuer' => $tlsInfo['issuer'],
    'httpRedirectsToHttps' => $httpRedirectsToHttps,
    'securityTxt' => $securityTxt,
    'robotsTxt' => $robotsTxt,
    'dns' => $dnsInfo,
    'exposedPaths' => $exposedPaths,
    'subdomains' => $subdomains,
    'cookieFindings' => $cookieFindings,
    'cspFindings' => $cspFindings,
]);
