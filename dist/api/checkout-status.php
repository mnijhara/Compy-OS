<?php
declare(strict_types=1);

/**
 * Comply OS — is Razorpay checkout configured?
 * GET returns { configured: bool } only. No keys, plan IDs or secrets.
 * Lets the pricing UI show honest waitlist wording until payments go live.
 */

require __DIR__ . '/billing-config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    header('Allow: GET');
    complyBillingJson(405, ['error' => 'Method not allowed. Use GET.']);
}

$config = complyBillingConfig();
$configured = ($config['RAZORPAY_KEY_ID'] ?? '') !== ''
    && ($config['RAZORPAY_KEY_SECRET'] ?? '') !== ''
    && ($config['RAZORPAY_PLAN_WATCH_MONTHLY'] ?? '') !== ''
    && ($config['RAZORPAY_PLAN_GROWTH_MONTHLY'] ?? '') !== '';

header('Cache-Control: public, max-age=60');
complyBillingJson(200, ['configured' => $configured]);
