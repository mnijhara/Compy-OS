<?php
declare(strict_types=1);

/**
 * Shared billing configuration loader.
 *
 * Secrets come from environment variables, or from a PHP file placed
 * ABOVE the document root named .comply_os_config.php returning an array:
 *
 *   <?php return [
 *     'RAZORPAY_KEY_ID' => 'rzp_live_...',
 *     'RAZORPAY_KEY_SECRET' => '...',
 *     'RAZORPAY_WEBHOOK_SECRET' => '...',
 *     'RAZORPAY_PLAN_WATCH_MONTHLY' => 'plan_...',
 *     'RAZORPAY_PLAN_WATCH_ANNUAL' => 'plan_...',
 *     'RAZORPAY_PLAN_GROWTH_MONTHLY' => 'plan_...',
 *     'RAZORPAY_PLAN_GROWTH_ANNUAL' => 'plan_...',
 *     'SLACK_WEBHOOK_URL' => 'https://hooks.slack.com/services/...', // optional alerts
 *   ];
 *
 * Never commit real secrets to the repository.
 */

function complyBillingConfig(): array
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }
    $config = [];
    $docRoot = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
    if ($docRoot !== '') {
        $file = dirname($docRoot) . '/.comply_os_config.php';
        if (@is_file($file)) {
            $loaded = include $file;
            if (is_array($loaded)) {
                $config = $loaded;
            }
        }
    }
    foreach ([
        'RAZORPAY_KEY_ID', 'RAZORPAY_KEY_SECRET', 'RAZORPAY_WEBHOOK_SECRET',
        'RAZORPAY_PLAN_WATCH_MONTHLY', 'RAZORPAY_PLAN_WATCH_ANNUAL',
        'RAZORPAY_PLAN_GROWTH_MONTHLY', 'RAZORPAY_PLAN_GROWTH_ANNUAL', 'SLACK_WEBHOOK_URL',
    ] as $key) {
        $env = getenv($key);
        if (is_string($env) && $env !== '') {
            $config[$key] = $env;
        }
    }
    return $config;
}

function complyBillingStorePath(string $name): ?string
{
    $docRoot = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
    $candidates = [];
    if ($docRoot !== '') {
        $candidates[] = dirname($docRoot) . '/.' . $name;
    }
    $candidates[] = __DIR__ . '/.' . $name;
    foreach ($candidates as $path) {
        $dir = dirname($path);
        if (@is_dir($dir) && @is_writable($dir)) {
            return $path;
        }
    }
    return null;
}

function complyBillingAppend(string $name, array $record): bool
{
    $path = complyBillingStorePath($name);
    if ($path === null) {
        return false;
    }
    $line = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    $written = @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
    if ($written !== false) {
        @chmod($path, 0600);
        return true;
    }
    return false;
}

function complyBillingJson(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}
