<?php
declare(strict_types=1);

/**
 * Comply OS — Razorpay webhook.
 *
 * This is the ONLY place subscription entitlements are granted or revoked.
 * Every event is verified with the webhook secret (HMAC-SHA256 over the
 * raw body) and appended to a non-web-accessible JSONL ledger. Duplicate
 * deliveries are de-duplicated by Razorpay's event id.
 *
 * Configure in Razorpay Dashboard → Webhooks:
 *   URL:    https://complyos.online/api/razorpay-webhook.php
 *   Events: subscription.authenticated, subscription.activated,
 *           subscription.charged, subscription.pending,
 *           subscription.paused, subscription.resumed,
 *           subscription.cancelled, subscription.halted,
 *           subscription.completed, payment.failed
 */

require __DIR__ . '/billing-config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    complyBillingJson(405, ['error' => 'Method not allowed.']);
}

$config = complyBillingConfig();
$secret = (string) ($config['RAZORPAY_WEBHOOK_SECRET'] ?? '');
$rawBody = file_get_contents('php://input');
if ($secret === '' || $rawBody === false || $rawBody === '') {
    complyBillingJson(503, ['error' => 'Webhook is not configured.']);
}

$signature = (string) ($_SERVER['HTTP_X_RAZORPAY_SIGNATURE'] ?? '');
$expected = hash_hmac('sha256', $rawBody, $secret);
if ($signature === '' || !hash_equals($expected, $signature)) {
    complyBillingJson(400, ['error' => 'Invalid webhook signature.']);
}

$payload = json_decode($rawBody, true);
if (!is_array($payload)) {
    complyBillingJson(400, ['error' => 'Invalid JSON payload.']);
}

$event = (string) ($payload['event'] ?? '');
$eventId = (string) ($_SERVER['HTTP_X_RAZORPAY_EVENT_ID'] ?? '');
$entity = $payload['payload']['subscription']['entity'] ?? null;
$payment = $payload['payload']['payment']['entity'] ?? null;
if (!is_array($entity)) {
    $entity = [];
}
if (!is_array($payment)) {
    $payment = [];
}
$notes = is_array($entity['notes'] ?? null) ? $entity['notes'] : [];

$statusByEvent = [
    'subscription.authenticated' => 'authenticated',
    'subscription.activated' => 'active',
    'subscription.charged' => 'active',
    'subscription.pending' => 'past_due',
    'subscription.paused' => 'paused',
    'subscription.resumed' => 'active',
    'subscription.cancelled' => 'cancelled',
    'subscription.halted' => 'halted',
    'subscription.completed' => 'completed',
    'payment.failed' => 'payment_failed',
];
if (!isset($statusByEvent[$event])) {
    // Acknowledge unrelated events so Razorpay stops retrying them.
    complyBillingJson(200, ['ok' => true, 'ignored' => $event]);
}

// De-duplicate by event id against the existing ledger.
if ($eventId !== '') {
    $path = complyBillingStorePath('comply_os_subscriptions.jsonl');
    if ($path !== null && @is_file($path)) {
        $existing = @file_get_contents($path);
        if (is_string($existing) && str_contains($existing, '"eventId":"' . $eventId . '"')) {
            complyBillingJson(200, ['ok' => true, 'duplicate' => true]);
        }
    }
}

$record = [
    'event' => $event,
    'eventId' => $eventId,
    'receivedAt' => gmdate('Y-m-d\TH:i:s.000\Z'),
    'subscriptionId' => (string) ($entity['id'] ?? ($payment['subscription_id'] ?? '')),
    'customerId' => (string) ($entity['customer_id'] ?? ''),
    'email' => (string) ($notes['email'] ?? ($payment['email'] ?? '')),
    'domain' => (string) ($notes['domain'] ?? ''),
    'plan' => (string) ($notes['plan'] ?? ''),
    'cycle' => (string) ($notes['cycle'] ?? ''),
    'status' => $statusByEvent[$event],
    'currentEnd' => isset($entity['current_end']) && is_numeric($entity['current_end'])
        ? gmdate('Y-m-d\TH:i:s.000\Z', (int) $entity['current_end'])
        : null,
];

if (!complyBillingAppend('comply_os_subscriptions.jsonl', $record)) {
    // Non-2xx makes Razorpay retry, which is what we want if storage failed.
    complyBillingJson(503, ['error' => 'Could not record the event.']);
}

complyBillingJson(200, ['ok' => true]);
