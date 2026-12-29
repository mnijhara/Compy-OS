<?php
declare(strict_types=1);

/**
 * Comply OS — create a Razorpay subscription.
 *
 * POST JSON { "plan": "watch|growth", "cycle": "monthly|annual",
 *             "email": "...", "domain": "example.com" }
 *
 * Returns { configured: false } until Razorpay keys + plan IDs are set
 * server-side, so the UI can offer honest early-access signup instead of
 * a broken checkout. Entitlements are granted only by the webhook.
 */

require __DIR__ . '/billing-config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    complyBillingJson(405, ['error' => 'Method not allowed. Use POST JSON.']);
}

// Same-origin guard
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $originHost = strtolower((string) parse_url($origin, PHP_URL_HOST));
    $serverHost = strtolower((string) preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
    if (!in_array($originHost, array_filter([$serverHost, 'complyos.online', 'www.complyos.online']), true)) {
        complyBillingJson(403, ['configured' => true, 'error' => 'Cross-origin requests are not permitted.']);
    }
}

$rawBody = file_get_contents('php://input', false, null, 0, 4096);
$input = $rawBody !== false ? json_decode($rawBody, true) : null;
if (!is_array($input)) {
    complyBillingJson(400, ['configured' => true, 'error' => 'Invalid JSON payload.']);
}

$plan = (string) ($input['plan'] ?? '');
$cycle = (string) ($input['cycle'] ?? '');
$email = strtolower(trim((string) ($input['email'] ?? '')));
$domain = strtolower(trim((string) ($input['domain'] ?? '')));
$domain = preg_replace('#^https?://#', '', $domain) ?? '';
$domain = explode('/', $domain)[0];

if (!in_array($plan, ['watch', 'growth'], true) || !in_array($cycle, ['monthly', 'annual'], true)) {
    complyBillingJson(400, ['configured' => true, 'error' => 'Unknown plan or billing cycle.']);
}
if ($email === '' || strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    complyBillingJson(400, ['configured' => true, 'error' => 'Please enter a valid email address.']);
}
if (!preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/', $domain)) {
    complyBillingJson(400, ['configured' => true, 'error' => 'Please enter a valid domain.']);
}

$config = complyBillingConfig();
$keyId = (string) ($config['RAZORPAY_KEY_ID'] ?? '');
$keySecret = (string) ($config['RAZORPAY_KEY_SECRET'] ?? '');
$planKey = 'RAZORPAY_PLAN_' . strtoupper($plan) . '_' . strtoupper($cycle);
$razorpayPlanId = (string) ($config[$planKey] ?? '');

if ($keyId === '' || $keySecret === '' || $razorpayPlanId === '') {
    complyBillingJson(200, [
        'configured' => false,
        'error' => 'Payments are not switched on yet.',
    ]);
}

function razorpayRequest(string $keyId, string $keySecret, string $path, array $payload): ?array
{
    $ch = curl_init('https://api.razorpay.com/v1' . $path);
    if ($ch === false) {
        return null;
    }
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 20,
        CURLOPT_USERPWD => $keyId . ':' . $keySecret,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_POSTFIELDS => json_encode($payload),
    ]);
    $body = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    if (!is_string($body) || $status < 200 || $status >= 300) {
        return null;
    }
    $decoded = json_decode($body, true);
    return is_array($decoded) ? $decoded : null;
}

// Create (or reuse by email on Razorpay's side) a customer, then subscription.
$customer = razorpayRequest($keyId, $keySecret, '/customers', [
    'email' => $email,
    'fail_existing' => 0,
    'notes' => ['domain' => $domain, 'source' => 'complyos.online'],
]);
$customerId = is_array($customer) ? (string) ($customer['id'] ?? '') : '';

$subscriptionPayload = [
    'plan_id' => $razorpayPlanId,
    'total_count' => $cycle === 'annual' ? 10 : 120,
    'customer_notify' => 1,
    'notes' => [
        'email' => $email,
        'domain' => $domain,
        'plan' => $plan,
        'cycle' => $cycle,
    ],
];
if ($customerId !== '') {
    $subscriptionPayload['customer_id'] = $customerId;
}

$subscription = razorpayRequest($keyId, $keySecret, '/subscriptions', $subscriptionPayload);
$subscriptionId = is_array($subscription) ? (string) ($subscription['id'] ?? '') : '';
if ($subscriptionId === '') {
    complyBillingJson(502, [
        'configured' => true,
        'error' => 'Payment provider could not create the subscription. Please try again.',
    ]);
}

complyBillingAppend('comply_os_subscriptions.jsonl', [
    'event' => 'checkout_created',
    'createdAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
    'subscriptionId' => $subscriptionId,
    'customerId' => $customerId,
    'email' => $email,
    'domain' => $domain,
    'plan' => $plan,
    'cycle' => $cycle,
    'status' => 'created',
]);

complyBillingJson(200, [
    'configured' => true,
    'subscriptionId' => $subscriptionId,
    'keyId' => $keyId,
]);
