<?php
/**
 * Unified Payment Process Module (Single-File Architecture)
 *
 * Independent from Appointment Management and connected via foreign keys to
 * Patients, Doctors, Appointments, Invoices, and Bills.
 *
 * Routes handled cleanly inside this single file:
 *   POST payments.php?webhook=1      -> HMAC-SHA256 verified gateway callback
 *   GET  payments.php?pdf=<id>       -> Binary PDF 1.4 receipt download
 *   GET  payments.php?receipt=<id>   -> Printable official receipt with QR code
 *   GET  payments.php?tab=dashboard  -> 6-KPI Payment Dashboard (default)
 *   GET  payments.php?tab=pay        -> Collect / Make Payment + Unique UPI QR & Scanner
 *   GET  payments.php?tab=history    -> Full Payment Records + CSV Export
 *   GET  payments.php?tab=invoices   -> Auto-Generate & Manage Invoices (Staff)
 *   GET  payments.php?tab=verify     -> Verify Pending Payments & Method Toggles (Staff)
 *
 * Security Guarantees:
 *   - Never collects or stores card numbers, expiry, CVV, PIN, or banking passwords.
 *   - Never marks online/UPI/QR/Net Banking payments successful without server verification.
 *   - Strict RBAC, patient ownership enforcement, CSRF on forms, and HMAC-SHA256 on webhooks.
 */

declare(strict_types=1);

// ============================================================================
// 1. SIGNED PAYMENT GATEWAY WEBHOOK (POST payments.php?webhook=1)
// ============================================================================
if (isset($_GET['webhook']) && $_GET['webhook'] === '1') {
    require_once __DIR__ . '/config/database.php';
    require_once __DIR__ . '/config/payment_gateway.php';
    require_once __DIR__ . '/includes/functions.php';
    require_once __DIR__ . '/includes/payment_helper.php';

    header('Content-Type: application/json; charset=UTF-8');

    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Method Not Allowed. Use POST.']);
        exit;
    }

    $cfg = get_payment_gateway_config();
    $provider = $cfg['provider'];

    if ($provider === 'razorpay') {
        $secret = (string)($cfg['razorpay']['webhook_secret'] ?: $cfg['razorpay']['key_secret']);
        $sigHeader = (string)($_SERVER['HTTP_X_RAZORPAY_SIGNATURE'] ?? '');
    } elseif ($provider === 'stripe') {
        $secret = (string)$cfg['stripe']['webhook_secret'];
        $sigHeader = (string)($_SERVER['HTTP_STRIPE_SIGNATURE'] ?? '');
    } else {
        $secret = (string)$cfg['manual_upi']['webhook_secret'];
        $sigHeader = (string)($_SERVER['HTTP_X_PAYMENT_SIGNATURE'] ?? '');
    }

    if ($secret === '') {
        http_response_code(503);
        echo json_encode([
            'ok'    => false,
            'error' => 'Gateway webhook secret is not configured on the server.',
        ]);
        exit;
    }

    $rawBody = file_get_contents('php://input');
    if ($rawBody === false || trim($rawBody) === '') {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Empty webhook payload.']);
        exit;
    }

    $signatureValid = false;
    if ($provider === 'stripe') {
        $parts = [];
        foreach (explode(',', $sigHeader) as $item) {
            $kv = explode('=', trim($item), 2);
            if (count($kv) === 2) {
                $parts[$kv[0]] = $kv[1];
            }
        }
        if (!empty($parts['t']) && !empty($parts['v1'])) {
            $expected = hash_hmac('sha256', $parts['t'] . '.' . $rawBody, $secret);
            $signatureValid = hash_equals($expected, $parts['v1']);
        }
    } else {
        $expected = hash_hmac('sha256', $rawBody, $secret);
        $signatureValid = ($sigHeader !== '' && hash_equals($expected, $sigHeader));
    }

    if (!$signatureValid) {
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Invalid webhook signature. Payment status was not modified.']);
        exit;
    }

    $payload = json_decode($rawBody, true);
    if (!is_array($payload)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid JSON payload.']);
        exit;
    }

    $paymentId      = (int)($payload['payment_id'] ?? 0);
    $gatewayOrderId = trim((string)($payload['gateway_order_id'] ?? ''));
    $gatewayPayId   = trim((string)($payload['gateway_payment_id'] ?? ''));
    $eventStatus    = strtolower(trim((string)($payload['status'] ?? '')));
    $paidAmount     = (float)($payload['amount'] ?? 0);

    if ($paymentId <= 0 || !in_array($eventStatus, ['successful', 'failed'], true)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Missing or invalid payment_id or status.']);
        exit;
    }

    try {
        ensure_payment_module_schema($pdo);
        $pdo->beginTransaction();

        $stmt = $pdo->prepare(
            'SELECT p.*, b.invoice_number, b.patient_payable, b.total_amount, b.insurance_coverage, b.paid_amount
             FROM payments p
             INNER JOIN bills b ON b.id = p.bill_id
             WHERE p.id = ? FOR UPDATE'
        );
        $stmt->execute([$paymentId]);
        $payment = $stmt->fetch();

        if (!$payment) {
            $pdo->rollBack();
            http_response_code(404);
            echo json_encode(['ok' => false, 'error' => 'Payment record not found.']);
            exit;
        }
        if ($payment['payment_status'] !== 'pending') {
            $pdo->commit();
            echo json_encode(['ok' => true, 'message' => 'Payment already finalized.', 'status' => $payment['payment_status']]);
            exit;
        }

        if ($eventStatus === 'successful') {
            if ($paidAmount <= 0 || abs($paidAmount - (float)$payment['amount']) > 0.01) {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(['ok' => false, 'error' => 'Amount mismatch with server record.']);
                exit;
            }
            $payable = (float)($payment['patient_payable'] > 0 || $payment['insurance_coverage'] > 0 ? $payment['patient_payable'] : $payment['total_amount']);
            $newPaid = round((float)$payment['paid_amount'] + (float)$payment['amount'], 2);
            if ($newPaid > $payable + 0.009) {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(['ok' => false, 'error' => 'Payment exceeds remaining invoice balance.']);
                exit;
            }
            $pdo->prepare("UPDATE payments SET payment_status = 'successful', verified_at = NOW(), verification_notes = ? WHERE id = ?")
                ->execute(["Verified via signed {$provider} gateway webhook.", $paymentId]);
            $pdo->prepare("UPDATE upi_qr_references SET verification_status = 'verified', verified_at = NOW() WHERE payment_id = ?")
                ->execute([$paymentId]);
            $pdo->prepare('UPDATE bills SET paid_amount = ?, payment_status = ? WHERE id = ?')
                ->execute([$newPaid, resolve_bill_status($payable, $newPaid, false), (int)$payment['bill_id']]);
            sync_invoice_from_bill($pdo, (int)$payment['bill_id']);
        } else {
            $pdo->prepare("UPDATE payments SET payment_status = 'failed', verified_at = NOW(), verification_notes = ? WHERE id = ?")
                ->execute(["Gateway callback reported failure ({$provider}).", $paymentId]);
            $pdo->prepare("UPDATE upi_qr_references SET verification_status = 'rejected', verified_at = NOW(), rejection_reason = ? WHERE payment_id = ?")
                ->execute(['Gateway reported failure.', $paymentId]);
        }

        $txnCode = generate_unique_code($pdo, 'payment_transactions', 'transaction_code', 'TXN');
        $pdo->prepare(
            "INSERT INTO payment_transactions (
                transaction_code, payment_id, bill_id, event_type, payment_method, amount,
                external_reference, gateway_name, gateway_order_id, gateway_payment_id, gateway_signature_verified, status, remarks
            ) VALUES (?, ?, ?, 'gateway_callback', ?, ?, ?, ?, ?, ?, 1, ?, ?)"
        )->execute([
            $txnCode,
            $paymentId,
            (int)$payment['bill_id'],
            $payment['payment_method'],
            (float)$payment['amount'],
            $gatewayPayId !== '' ? $gatewayPayId : $payment['transaction_reference'],
            $provider,
            $gatewayOrderId !== '' ? $gatewayOrderId : null,
            $gatewayPayId !== '' ? $gatewayPayId : null,
            $eventStatus,
            "HMAC-SHA256 verified webhook ({$provider}).",
        ]);

        $pdo->commit();
        echo json_encode(['ok' => true, 'payment_id' => $paymentId, 'status' => $eventStatus]);
    } catch (Throwable $ex) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('Gateway webhook error: ' . $ex->getMessage());
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Server error processing gateway callback.']);
    }
    exit;
}

// ============================================================================
// 2. AUTHENTICATED PORTAL BOOTSTRAP
// ============================================================================
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/config/payment_gateway.php';
require_once __DIR__ . '/includes/pdf_generator.php';
require_role(['admin', 'receptionist', 'patient']);

ensure_payment_module_schema($pdo);

$role      = current_user_role();
$isStaff   = in_array($role, ['admin', 'receptionist'], true);
$patientId = $role === 'patient' ? get_patient_id_by_user($pdo, current_user_id()) : null;

if ($role === 'patient' && $patientId === null) {
    set_flash('error', 'Patient profile not found. Please contact reception.');
    redirect('patient/dashboard.php');
}

/**
 * Helper: fetch full receipt record with ownership guard.
 */
$fetchReceipt = static function (int $paymentId) use ($pdo, $role): ?array {
    if ($paymentId <= 0) {
        return null;
    }
    $stmt = $pdo->prepare(
        'SELECT p.*,
                b.invoice_number, b.consultation_fee, b.lab_charges, b.medication_charges, b.other_charges,
                b.subtotal, b.discount_amount, b.tax_rate, b.tax_amount, b.total_amount,
                b.insurance_coverage, b.patient_payable, b.paid_amount, b.payment_status AS bill_status,
                a.appointment_code, a.appointment_date, dep.name AS department_name,
                du.full_name AS doctor_name,
                pu.full_name AS patient_name, pu.email AS patient_email, pu.phone AS patient_phone,
                pt.patient_code, pt.user_id AS patient_user_id,
                vb.full_name AS verified_by_name,
                (SELECT pt2.transaction_code FROM payment_transactions pt2 WHERE pt2.payment_id = p.id ORDER BY pt2.id ASC LIMIT 1) AS txn_code
         FROM payments p
         INNER JOIN bills b ON b.id = p.bill_id
         INNER JOIN appointments a ON a.id = b.appointment_id
         INNER JOIN departments dep ON dep.id = a.department_id
         INNER JOIN doctors d ON d.id = a.doctor_id
         INNER JOIN users du ON du.id = d.user_id
         INNER JOIN patients pt ON pt.id = p.patient_id
         INNER JOIN users pu ON pu.id = pt.user_id
         LEFT JOIN users vb ON vb.id = p.verified_by_user_id
         WHERE p.id = ? LIMIT 1'
    );
    $stmt->execute([$paymentId]);
    $row = $stmt->fetch();
    if (!$row) {
        return null;
    }
    if ($role === 'patient' && (int)$row['patient_user_id'] !== current_user_id()) {
        return null;
    }
    return $row;
};

// ============================================================================
// 3. BINARY PDF RECEIPT DOWNLOAD (GET payments.php?pdf=<id>)
// ============================================================================
if (isset($_GET['pdf'])) {
    $pdfPaymentId = (int)$_GET['pdf'];
    $r = $fetchReceipt($pdfPaymentId);
    if (!$r) {
        set_flash('error', 'Receipt not found or access denied.');
        redirect('payments.php?tab=history');
    }
    $clinic = [
        'name'    => get_clinic_setting('clinic_name', APP_NAME, $pdo),
        'address' => get_clinic_setting('clinic_address', CLINIC_ADDRESS, $pdo),
        'phone'   => get_clinic_setting('clinic_phone', CLINIC_PHONE, $pdo),
        'email'   => get_clinic_setting('clinic_email', CLINIC_EMAIL, $pdo),
    ];
    $currencyCode = get_clinic_setting('currency_code', 'INR', $pdo);
    $pdfBytes = build_payment_receipt_pdf($r, $clinic, $currencyCode);
    $safeName = preg_replace('/[^A-Za-z0-9\-_]/', '', (string)$r['receipt_number']) ?: ('receipt-' . $pdfPaymentId);
    if (ob_get_length()) {
        ob_end_clean();
    }
    header('Content-Type: application/pdf');
    header('Content-Disposition: attachment; filename="' . $safeName . '.pdf"');
    header('Content-Length: ' . strlen($pdfBytes));
    header('Cache-Control: private, max-age=0, must-revalidate');
    header('X-Content-Type-Options: nosniff');
    echo $pdfBytes;
    exit;
}

// ============================================================================
// 4. POST ACTIONS (CSRF Protected)
// ============================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $action = trim((string)($_POST['action'] ?? ''));

    if ($action === 'generate_invoice_for_appt' && $isStaff) {
        $apptId = (int)($_POST['appointment_id'] ?? 0);
        if ($apptId > 0) {
            $docFeeStmt = $pdo->prepare(
                'SELECT a.id, d.consultation_fee FROM appointments a INNER JOIN doctors d ON d.id = a.doctor_id WHERE a.id = ? LIMIT 1'
            );
            $docFeeStmt->execute([$apptId]);
            $apptRow = $docFeeStmt->fetch();
            if ($apptRow) {
                $res = create_invoice_safe($pdo, [
                    'appointment_id'   => $apptId,
                    'consultation_fee' => (float)$apptRow['consultation_fee'],
                    'notes'            => 'Auto-generated from Payment Process module.',
                ], current_user_id());
                set_flash($res['success'] ? 'success' : 'error', $res['message']);
                if (!empty($res['bill_id'])) {
                    redirect('payments.php?tab=pay&bill_id=' . (int)$res['bill_id']);
                }
            } else {
                set_flash('error', 'Appointment not found.');
            }
        }
        redirect('payments.php?tab=pay');
    }

    if ($action === 'save_invoice' && $isStaff) {
        $res = save_invoice_safe($pdo, [
            'appointment_id'      => (int)($_POST['appointment_id'] ?? 0),
            'insurance_policy_id' => !empty($_POST['insurance_policy_id']) ? (int)$_POST['insurance_policy_id'] : null,
            'consultation_fee'    => (float)($_POST['consultation_fee'] ?? 0),
            'lab_charges'         => (float)($_POST['lab_charges'] ?? 0),
            'medication_charges'  => (float)($_POST['medication_charges'] ?? 0),
            'other_charges'       => (float)($_POST['other_charges'] ?? 0),
            'discount_amount'     => (float)($_POST['discount_amount'] ?? 0),
            'tax_rate'            => isset($_POST['tax_rate']) && $_POST['tax_rate'] !== '' ? (float)$_POST['tax_rate'] : null,
            'insurance_coverage'  => (float)($_POST['insurance_coverage'] ?? 0),
            'notes'               => trim((string)($_POST['notes'] ?? '')),
        ], current_user_id());
        set_flash($res['success'] ? 'success' : 'error', $res['message']);
        redirect('payments.php?tab=invoices');
    }

    if ($action === 'submit_payment') {
        $billId  = (int)($_POST['bill_id'] ?? 0);
        $method  = strtolower(trim((string)($_POST['payment_method'] ?? ($isStaff ? 'cash' : 'qr_code'))));
        $amount  = (float)($_POST['amount'] ?? 0);
        $ref     = trim((string)($_POST['transaction_reference'] ?? ''));
        $notes   = trim((string)($_POST['notes'] ?? ''));
        $qrTok   = trim((string)($_POST['qr_token'] ?? ''));
        $scanSrc = trim((string)($_POST['scan_source'] ?? ($method === 'qr_code' ? 'qr_scan' : 'manual_upi')));

        $payerParts = [];
        $upiHandle  = trim((string)($_POST['payer_upi'] ?? ''));
        $cardLast4  = preg_replace('/\D+/', '', (string)($_POST['card_last4'] ?? ''));
        $cardBrand  = trim((string)($_POST['card_brand'] ?? ''));
        $bankName   = trim((string)($_POST['bank_name'] ?? ''));
        if ($upiHandle !== '' && in_array($method, ['upi', 'qr_code'], true)) {
            $payerParts[] = $upiHandle;
        }
        if ($cardLast4 !== '' && strlen($cardLast4) === 4 && in_array($method, ['debit_card', 'credit_card'], true)) {
            $payerParts[] = ($cardBrand !== '' ? $cardBrand . ' ' : '') . 'Card ending ' . $cardLast4;
        }
        if ($bankName !== '' && in_array($method, ['net_banking', 'bank_transfer'], true)) {
            $payerParts[] = 'Bank: ' . $bankName;
        }
        if ($method === 'cash') {
            $payerParts[] = 'Counter Cash';
        }

        $res = record_payment_safe($pdo, [
            'bill_id'               => $billId,
            'amount'                => $amount,
            'payment_method'        => $method,
            'transaction_reference' => $ref,
            'payer_details'         => implode(' · ', $payerParts),
            'notes'                 => $notes,
            'qr_token'              => $qrTok,
            'scan_source'           => $scanSrc,
            'is_patient_submission' => !$isStaff,
            'enforce_patient_id'    => $patientId,
            'staff_verified'        => $isStaff && !empty($_POST['staff_verified']),
        ], current_user_id());

        set_flash($res['success'] ? 'success' : 'error', $res['message']);
        if ($res['success'] && !empty($res['payment_id'])) {
            redirect('payments.php?receipt=' . (int)$res['payment_id']);
        }
        redirect('payments.php?tab=pay' . ($billId > 0 ? '&bill_id=' . $billId : ''));
    }

    if ($action === 'verify_payment' && $isStaff) {
        $paymentId = (int)($_POST['payment_id'] ?? 0);
        $decision  = (string)($_POST['decision'] ?? '');
        $notes     = trim((string)($_POST['verification_notes'] ?? ''));
        $res = verify_upi_payment_safe($pdo, $paymentId, $decision, current_user_id(), $notes);
        set_flash($res['success'] ? 'success' : 'error', $res['message']);
        redirect('payments.php?tab=verify');
    }

    if ($action === 'toggle_method' && $role === 'admin') {
        $methodId  = (int)($_POST['method_id'] ?? 0);
        $isEnabled = !empty($_POST['is_enabled']) ? 1 : 0;
        if ($methodId > 0) {
            $pdo->prepare('UPDATE payment_methods SET is_enabled = ? WHERE id = ?')->execute([$isEnabled, $methodId]);
            set_flash('success', 'Payment method availability updated.');
        }
        redirect('payments.php?tab=verify');
    }
}

// ============================================================================
// 5. PRINTABLE RECEIPT VIEW (GET payments.php?receipt=<id>)
// ============================================================================
if (isset($_GET['receipt'])) {
    $receiptId = (int)$_GET['receipt'];
    $r = $fetchReceipt($receiptId);
    if (!$r) {
        set_flash('error', 'Receipt not found or access denied.');
        redirect('payments.php?tab=history');
    }

    $clinicName  = get_clinic_setting('clinic_name', APP_NAME, $pdo);
    $clinicAddr  = get_clinic_setting('clinic_address', CLINIC_ADDRESS, $pdo);
    $clinicPhone = get_clinic_setting('clinic_phone', CLINIC_PHONE, $pdo);
    $clinicEmail = get_clinic_setting('clinic_email', CLINIC_EMAIL, $pdo);
    $payable     = (float)($r['patient_payable'] > 0 || $r['insurance_coverage'] > 0 ? $r['patient_payable'] : $r['total_amount']);
    $remaining   = max(0.0, $payable - (float)$r['paid_amount']);
    $receiptQr   = 'RECEIPT:' . $r['receipt_number'] . '|INV:' . $r['invoice_number'] . '|AMT:' . number_format((float)$r['amount'], 2, '.', '') . '|STATUS:' . strtoupper((string)$r['payment_status']);

    $pageTitle    = 'Payment Receipt';
    $pageSubtitle = (string)$r['receipt_number'];
    $activeNav    = 'payment_process';
    require_once __DIR__ . '/includes/header.php';
    ?>
    <div class="action-group no-print" style="margin-bottom:16px;">
        <a href="<?= e(url('payments.php?tab=history')) ?>" class="btn btn-secondary">&larr; Back to Payment History</a>
        <button type="button" class="btn btn-primary" data-print>Print Receipt</button>
        <a href="<?= e(url('payments.php?pdf=' . $receiptId)) ?>" class="btn btn-success">Download PDF Receipt</a>
        <?php if ($isStaff && $r['payment_status'] === 'pending'): ?>
            <a href="<?= e(url('payments.php?tab=verify')) ?>" class="btn btn-warning">Go to Verification Queue</a>
        <?php endif; ?>
    </div>

    <div class="receipt-sheet">
        <div class="receipt-head">
            <div>
                <h2 style="margin:0 0 4px;font-size:22px;color:var(--primary);"><?= e($clinicName) ?></h2>
                <p class="text-muted" style="margin:0;font-size:13px;"><?= e($clinicAddr) ?></p>
                <p class="text-muted" style="margin:2px 0 0;font-size:13px;"><?= e($clinicPhone) ?> &middot; <?= e($clinicEmail) ?></p>
            </div>
            <div style="text-align:right;">
                <p style="margin:0;font-size:12px;color:var(--text-muted);font-weight:700;">OFFICIAL PAYMENT RECEIPT</p>
                <p class="mono" style="margin:2px 0 6px;font-size:18px;font-weight:700;"><?= e($r['receipt_number']) ?></p>
                <span class="badge <?= e(status_badge_class((string)$r['payment_status'])) ?>"><?= e(status_label((string)$r['payment_status'])) ?></span>
            </div>
        </div>

        <div class="detail-list">
            <div class="detail-item"><strong>Patient</strong><span><?= e($r['patient_name']) ?> <small class="mono text-muted">(<?= e($r['patient_code']) ?>)</small></span></div>
            <div class="detail-item"><strong>Payment ID &amp; Invoice</strong><span class="mono">#<?= (int)$r['id'] ?> &middot; <?= e($r['invoice_number']) ?></span></div>
            <div class="detail-item"><strong>Appointment &amp; Department</strong><span><span class="mono"><?= e($r['appointment_code']) ?></span> &mdash; <?= e($r['department_name']) ?></span></div>
            <div class="detail-item"><strong>Attending Doctor</strong><span><?= e($r['doctor_name']) ?></span></div>
            <div class="detail-item"><strong>Payment Date</strong><span><?= e(format_datetime($r['payment_date'])) ?></span></div>
            <div class="detail-item"><strong>Payment Method</strong><span><?= e(payment_method_label((string)$r['payment_method'])) ?></span></div>
            <div class="detail-item"><strong>Transaction / UTR ID</strong><span class="mono"><?= e($r['transaction_reference'] ?: ($r['txn_code'] ?? '—')) ?></span></div>
            <div class="detail-item"><strong>Verification</strong><span><?= e($r['verified_by_name'] ? ('Verified by ' . $r['verified_by_name']) : ($r['payment_status'] === 'pending' ? 'Pending server verification' : ($r['payment_status'] === 'failed' ? 'Failed / Rejected' : '—'))) ?></span></div>
        </div>

        <table class="data-table" style="border:1px solid var(--border-color);margin-top:10px;">
            <thead><tr><th>Service / Charge Description</th><th class="text-right">Amount</th></tr></thead>
            <tbody>
                <tr><td>Consultation Fee (<?= e($r['department_name']) ?>)</td><td class="text-right tabular-nums"><?= e(format_currency($r['consultation_fee'])) ?></td></tr>
                <tr><td>Laboratory Charges</td><td class="text-right tabular-nums"><?= e(format_currency($r['lab_charges'])) ?></td></tr>
                <tr><td>Medication Charges</td><td class="text-right tabular-nums"><?= e(format_currency($r['medication_charges'])) ?></td></tr>
                <tr><td>Other Charges</td><td class="text-right tabular-nums"><?= e(format_currency($r['other_charges'])) ?></td></tr>
                <tr><td>Discount</td><td class="text-right tabular-nums">-<?= e(format_currency($r['discount_amount'])) ?></td></tr>
                <tr><td>Tax (<?= e((string)$r['tax_rate']) ?>%)</td><td class="text-right tabular-nums"><?= e(format_currency($r['tax_amount'])) ?></td></tr>
                <tr><td>Insurance Coverage</td><td class="text-right tabular-nums">-<?= e(format_currency($r['insurance_coverage'])) ?></td></tr>
                <tr><td><strong>Net Patient Payable</strong></td><td class="text-right tabular-nums"><strong><?= e(format_currency($payable)) ?></strong></td></tr>
            </tbody>
        </table>

        <div class="receipt-total-bar">
            <div><span class="text-muted" style="font-size:12.5px;display:block;">Amount On This Receipt</span><strong class="tabular-nums" style="font-size:20px;color:var(--primary);"><?= e(format_currency($r['amount'])) ?></strong></div>
            <div><span class="text-muted" style="font-size:12.5px;display:block;">Total Verified Paid</span><strong class="tabular-nums" style="font-size:18px;"><?= e(format_currency($r['paid_amount'])) ?></strong></div>
            <div><span class="text-muted" style="font-size:12.5px;display:block;">Remaining Balance</span><strong class="tabular-nums" style="font-size:18px;"><?= e(format_currency($remaining)) ?></strong></div>
        </div>

        <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;margin-top:18px;flex-wrap:wrap;">
            <div style="flex:1 1 260px;">
                <?php if (!empty($r['qr_token'])): ?><p class="form-help" style="margin:0 0 4px;"><strong>Unique QR Token:</strong> <span class="mono"><?= e($r['qr_token']) ?></span></p><?php endif; ?>
                <?php if (!empty($r['payer_details'])): ?><p class="form-help" style="margin:0 0 4px;"><strong>Payer Details:</strong> <?= e($r['payer_details']) ?></p><?php endif; ?>
                <?php if (!empty($r['verification_notes'])): ?><p class="form-help" style="margin:0 0 4px;"><strong>Verification Note:</strong> <?= e($r['verification_notes']) ?></p><?php endif; ?>
                <p class="form-help" style="margin:6px 0 0;">No full card numbers, CVV, PINs, or banking passwords are stored by this clinic system.</p>
            </div>
            <div class="qr-canvas-frame" data-qr-static="<?= e($receiptQr) ?>" data-qr-size="108" style="margin:0;padding:8px;"></div>
        </div>
    </div>
    <?php
    require_once __DIR__ . '/includes/footer.php';
    exit;
}

// ============================================================================
// 6. DETERMINE ACTIVE TAB & LOAD COMMON DATA
// ============================================================================
$allowedTabs = $isStaff ? ['dashboard', 'pay', 'history', 'invoices', 'verify'] : ['dashboard', 'pay', 'history'];
$tab = strtolower(trim((string)($_GET['tab'] ?? 'dashboard')));
if (!in_array($tab, $allowedTabs, true)) {
    $tab = 'dashboard';
}

$metrics       = get_payment_dashboard_metrics($pdo, $patientId);
$gatewayStatus = get_payment_gateway_public_status();
$qrEnabled     = get_clinic_setting('qr_payment_enabled', '1', $pdo) === '1';
$currencyCode  = get_clinic_setting('currency_code', 'INR', $pdo);
$currencySym   = get_clinic_setting('currency_symbol', '₹', $pdo);
$clinicUpi     = get_clinic_setting('clinic_upi_id', 'medicare.clinic@upi', $pdo);
$clinicPayee   = get_clinic_setting('clinic_payee_name', 'MediCare Clinic', $pdo);
$defaultTax    = get_clinic_setting('default_tax_rate', '0.00', $pdo);

// Handle CSV Export on History tab before outputting HTML
if ($tab === 'history' || isset($_GET['export'])) {
    $search   = trim((string)($_GET['q'] ?? ''));
    $methodF  = strtolower(trim((string)($_GET['method'] ?? '')));
    $statusF  = strtolower(trim((string)($_GET['status'] ?? '')));
    $dateFrom = trim((string)($_GET['date_from'] ?? ''));
    $dateTo   = trim((string)($_GET['date_to'] ?? ''));

    $where = [];
    $params = [];
    if ($patientId !== null) {
        $where[] = 'p.patient_id = ?';
        $params[] = $patientId;
    }
    if ($search !== '') {
        $like = '%' . $search . '%';
        $where[] = '(p.receipt_number LIKE ? OR pu.full_name LIKE ? OR b.invoice_number LIKE ? OR a.appointment_code LIKE ? OR p.transaction_reference LIKE ? OR p.qr_token LIKE ?)';
        array_push($params, $like, $like, $like, $like, $like, $like);
    }
    if ($methodF !== '' && array_key_exists($methodF, payment_method_options())) {
        $where[] = 'p.payment_method = ?';
        $params[] = $methodF;
    }
    if ($statusF !== '' && in_array($statusF, ['pending', 'successful', 'failed', 'refunded'], true)) {
        $where[] = 'p.payment_status = ?';
        $params[] = $statusF;
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom)) {
        $where[] = 'DATE(p.payment_date) >= ?';
        $params[] = $dateFrom;
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo)) {
        $where[] = 'DATE(p.payment_date) <= ?';
        $params[] = $dateTo;
    }
    $whereSql = !empty($where) ? ('WHERE ' . implode(' AND ', $where)) : '';

    $hStmt = $pdo->prepare(
        "SELECT p.id, p.receipt_number, p.amount, p.payment_method, p.payment_status,
                p.transaction_reference, p.payment_date, p.qr_token,
                b.invoice_number, a.id AS appointment_id, a.appointment_code,
                pu.full_name AS patient_name, pt.patient_code,
                (SELECT pt2.transaction_code FROM payment_transactions pt2 WHERE pt2.payment_id = p.id ORDER BY pt2.id ASC LIMIT 1) AS txn_code
         FROM payments p
         INNER JOIN bills b ON b.id = p.bill_id
         INNER JOIN appointments a ON a.id = b.appointment_id
         INNER JOIN patients pt ON pt.id = p.patient_id
         INNER JOIN users pu ON pu.id = pt.user_id
         {$whereSql}
         ORDER BY p.payment_date DESC, p.id DESC"
    );
    $hStmt->execute($params);
    $historyRows = $hStmt->fetchAll();

    if (isset($_GET['export']) && $_GET['export'] === 'csv') {
        $csvSafe = static function (string $val): string {
            return ($val !== '' && in_array($val[0], ['=', '+', '-', '@', "\t", "\r"], true)) ? ("'" . $val) : $val;
        };
        header('Content-Type: text/csv; charset=UTF-8');
        header('Content-Disposition: attachment; filename="payment-history-' . date('Y-m-d') . '.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['Payment ID', 'Receipt Number', 'Patient Name', 'Appointment ID', 'Invoice Number', 'Payment Date', 'Payment Method', 'Amount', 'Payment Status', 'Transaction ID']);
        foreach ($historyRows as $hr) {
            fputcsv($out, [
                (int)$hr['id'],
                $csvSafe((string)$hr['receipt_number']),
                $csvSafe((string)$hr['patient_name']),
                $csvSafe((string)$hr['appointment_code']),
                $csvSafe((string)$hr['invoice_number']),
                (string)$hr['payment_date'],
                $csvSafe(payment_method_label((string)$hr['payment_method'])),
                number_format((float)$hr['amount'], 2, '.', ''),
                $csvSafe(status_label((string)$hr['payment_status'])),
                $csvSafe((string)($hr['transaction_reference'] ?: ($hr['txn_code'] ?? ''))),
            ]);
        }
        fclose($out);
        exit;
    }
}

$pageTitle    = 'Payment Process';
$pageSubtitle = 'Cash, UPI, unique QR scanner, Debit/Credit Card, Net Banking, Invoices & PDF Receipts';
$activeNav    = 'payment_process';
require_once __DIR__ . '/includes/header.php';
?>

<div class="tabs-bar no-print" style="margin-bottom:18px;">
    <a href="<?= e(url('payments.php?tab=dashboard')) ?>" class="tab-link <?= $tab === 'dashboard' ? 'is-active' : '' ?>">Dashboard</a>
    <a href="<?= e(url('payments.php?tab=pay')) ?>" class="tab-link <?= $tab === 'pay' ? 'is-active' : '' ?>"><?= $isStaff ? 'Collect Payment' : 'Make Payment' ?></a>
    <a href="<?= e(url('payments.php?tab=history')) ?>" class="tab-link <?= $tab === 'history' ? 'is-active' : '' ?>">Payment History</a>
    <?php if ($isStaff): ?>
        <a href="<?= e(url('payments.php?tab=invoices')) ?>" class="tab-link <?= $tab === 'invoices' ? 'is-active' : '' ?>">Invoices</a>
        <a href="<?= e(url('payments.php?tab=verify')) ?>" class="tab-link <?= $tab === 'verify' ? 'is-active' : '' ?>">
            Verify Payments<?php if ($metrics['pending_count'] > 0): ?><span class="badge badge-warning" style="margin-left:6px;"><?= $metrics['pending_count'] ?></span><?php endif; ?>
        </a>
    <?php endif; ?>
</div>

<?php if ($tab === 'dashboard'): ?>
    <?php
    $methodSql = "
        SELECT pm.code, pm.display_name, pm.description, pm.requires_verification,
               COUNT(p.id) AS txn_count,
               COALESCE(SUM(CASE WHEN p.payment_status = 'successful' THEN p.amount ELSE 0 END), 0) AS collected_amount,
               SUM(CASE WHEN p.payment_status = 'pending' THEN 1 ELSE 0 END) AS pending_count
        FROM payment_methods pm
        LEFT JOIN payments p ON p.payment_method = pm.code" . ($patientId !== null ? ' AND p.patient_id = ?' : '') . "
        WHERE pm.is_enabled = 1
        GROUP BY pm.id, pm.code, pm.display_name, pm.description, pm.requires_verification, pm.sort_order
        ORDER BY pm.sort_order ASC, pm.id ASC";
    $mStmt = $pdo->prepare($methodSql);
    $mStmt->execute($patientId !== null ? [$patientId] : []);
    $methodStats = $mStmt->fetchAll();

    $recSql = "
        SELECT p.id, p.receipt_number, p.amount, p.payment_method, p.payment_status,
               p.transaction_reference, p.payment_date,
               b.invoice_number, a.appointment_code, pu.full_name AS patient_name,
               (SELECT pt2.transaction_code FROM payment_transactions pt2 WHERE pt2.payment_id = p.id ORDER BY pt2.id ASC LIMIT 1) AS txn_code
        FROM payments p
        INNER JOIN bills b ON b.id = p.bill_id
        INNER JOIN appointments a ON a.id = b.appointment_id
        INNER JOIN patients pt ON pt.id = p.patient_id
        INNER JOIN users pu ON pu.id = pt.user_id" . ($patientId !== null ? ' WHERE p.patient_id = ?' : '') . "
        ORDER BY p.payment_date DESC, p.id DESC LIMIT 10";
    $rStmt = $pdo->prepare($recSql);
    $rStmt->execute($patientId !== null ? [$patientId] : []);
    $recentPayments = $rStmt->fetchAll();
    ?>

    <div class="kpi-grid pay-kpi-grid-3">
        <div class="kpi-card kpi-card-blue">
            <p class="kpi-label">Total Payments</p>
            <p class="kpi-value tabular-nums"><?= $metrics['total_payments'] ?></p>
            <p class="kpi-meta"><?= $metrics['paid_count'] ?> successful &middot; <?= $metrics['pending_count'] ?> pending &middot; <?= $metrics['failed_count'] ?> failed</p>
        </div>
        <div class="kpi-card kpi-card-green">
            <p class="kpi-label">Paid Amount</p>
            <p class="kpi-value tabular-nums"><?= e(format_currency($metrics['paid_amount'])) ?></p>
            <p class="kpi-meta">Server-verified successful transactions</p>
        </div>
        <div class="kpi-card kpi-card-amber">
            <p class="kpi-label">Pending Payments</p>
            <p class="kpi-value tabular-nums"><?= $metrics['pending_count'] ?> <small style="font-size:14px;font-weight:600;color:var(--text-muted);">(<?= e(format_currency($metrics['pending_amount'])) ?>)</small></p>
            <p class="kpi-meta">Awaiting server / staff verification</p>
        </div>
        <div class="kpi-card kpi-card-danger">
            <p class="kpi-label">Failed Payments</p>
            <p class="kpi-value tabular-nums"><?= $metrics['failed_count'] ?> <small style="font-size:14px;font-weight:600;color:var(--text-muted);">(<?= e(format_currency($metrics['failed_amount'])) ?>)</small></p>
            <p class="kpi-meta">Rejected or unmatched references</p>
        </div>
        <div class="kpi-card kpi-card-teal">
            <p class="kpi-label">Today's Collections</p>
            <p class="kpi-value tabular-nums"><?= e(format_currency($metrics['today_collections'])) ?></p>
            <p class="kpi-meta">Verified on <?= e(date('M d, Y')) ?></p>
        </div>
        <div class="kpi-card kpi-card-navy">
            <p class="kpi-label">Monthly Revenue</p>
            <p class="kpi-value tabular-nums"><?= e(format_currency($metrics['monthly_revenue'])) ?></p>
            <p class="kpi-meta">Verified in <?= e(date('F Y')) ?></p>
        </div>
    </div>

    <div class="grid-2" style="margin-top:20px;">
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">Enabled Payment Methods</h3>
                <span class="badge badge-info"><?= count($methodStats) ?> Active</span>
            </div>
            <div class="table-responsive">
                <table class="data-table">
                    <thead><tr><th>Method</th><th>Verification</th><th class="text-right">Count</th><th class="text-right">Collected</th></tr></thead>
                    <tbody>
                        <?php foreach ($methodStats as $ms): ?>
                            <tr>
                                <td><strong><?= e($ms['display_name']) ?></strong><div class="text-muted" style="font-size:12px;"><?= e($ms['description'] ?? '') ?></div></td>
                                <td><span class="badge <?= (int)$ms['requires_verification'] === 1 ? 'badge-warning' : 'badge-success' ?>"><?= (int)$ms['requires_verification'] === 1 ? 'Verification Req.' : 'Direct / POS' ?></span></td>
                                <td class="text-right tabular-nums"><?= (int)$ms['txn_count'] ?></td>
                                <td class="text-right tabular-nums"><strong><?= e(format_currency($ms['collected_amount'])) ?></strong></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <h3 class="card-title">Gateway &amp; Security Status</h3>
                <span class="badge <?= $gatewayStatus['online_configured'] ? 'badge-success' : 'badge-warning' ?>"><?= $gatewayStatus['online_configured'] ? 'Gateway Ready' : 'Offline Manual Mode' ?></span>
            </div>
            <div class="detail-list" style="margin-bottom:14px;">
                <div class="detail-item"><strong>Active Provider</strong><span><?= e(strtoupper(str_replace('_', ' ', $gatewayStatus['provider']))) ?> (<?= e(ucfirst($gatewayStatus['mode'])) ?>)</span></div>
                <div class="detail-item"><strong>Clinic UPI ID</strong><span class="mono"><?= e($clinicUpi) ?></span></div>
                <div class="detail-item"><strong>Webhook Signature</strong><span><?= $gatewayStatus['webhook_ready'] ? 'HMAC-SHA256 enabled' : 'Manual verification active' ?></span></div>
                <div class="detail-item"><strong>Card Data Policy</strong><span>No card numbers, CVV, or bank passwords stored</span></div>
            </div>
            <div class="alert alert-info" style="margin:0;">
                Online UPI, QR Code, and Net Banking payments stay <strong>Pending</strong> until confirmed by authorized staff or a signed webhook at <span class="mono">payments.php?webhook=1</span>.
            </div>
        </div>
    </div>

    <div class="card" style="margin-top:20px;">
        <div class="card-header">
            <h3 class="card-title">Recent Transactions</h3>
            <a href="<?= e(url('payments.php?tab=history')) ?>" class="btn btn-sm btn-secondary">Full History &rarr;</a>
        </div>
        <div class="table-responsive">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Payment ID</th><th>Patient</th><th>Appointment / Invoice</th><th>Date</th><th>Method</th>
                        <th class="text-right">Amount</th><th>Status</th><th>Transaction ID</th><th class="no-print text-right">Receipt</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($recentPayments)): ?>
                        <tr><td colspan="9" class="text-center text-muted" style="padding:24px;">No payment records found yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($recentPayments as $rp): ?>
                            <tr>
                                <td class="mono"><strong>#<?= (int)$rp['id'] ?></strong><br><small class="text-muted"><?= e($rp['receipt_number']) ?></small></td>
                                <td><?= e($rp['patient_name']) ?></td>
                                <td class="mono"><?= e($rp['appointment_code']) ?><br><small class="text-muted"><?= e($rp['invoice_number']) ?></small></td>
                                <td><?= e(format_datetime($rp['payment_date'])) ?></td>
                                <td><?= e(payment_method_label((string)$rp['payment_method'])) ?></td>
                                <td class="text-right tabular-nums"><strong><?= e(format_currency($rp['amount'])) ?></strong></td>
                                <td><span class="badge <?= e(status_badge_class((string)$rp['payment_status'])) ?>"><?= e(status_label((string)$rp['payment_status'])) ?></span></td>
                                <td class="mono"><?= e($rp['transaction_reference'] ?: ($rp['txn_code'] ?? '—')) ?></td>
                                <td class="no-print text-right">
                                    <div class="action-group" style="justify-content:flex-end;">
                                        <a href="<?= e(url('payments.php?receipt=' . (int)$rp['id'])) ?>" class="btn btn-sm btn-secondary">View</a>
                                        <a href="<?= e(url('payments.php?pdf=' . (int)$rp['id'])) ?>" class="btn btn-sm btn-primary">PDF</a>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

<?php elseif ($tab === 'pay'): ?>
    <?php
    $availableMethods = get_enabled_payment_methods($pdo, !$isStaff);
    $billSql = "
        SELECT b.*, a.appointment_code, a.appointment_date,
               dep.name AS department_name, du.full_name AS doctor_name,
               pu.full_name AS patient_name, pt.patient_code,
               GREATEST(0, (CASE WHEN b.patient_payable > 0 OR b.insurance_coverage > 0 THEN b.patient_payable ELSE b.total_amount END) - b.paid_amount) AS balance_due
        FROM bills b
        INNER JOIN appointments a ON a.id = b.appointment_id
        INNER JOIN departments dep ON dep.id = a.department_id
        INNER JOIN doctors d ON d.id = a.doctor_id
        INNER JOIN users du ON du.id = d.user_id
        INNER JOIN patients pt ON pt.id = b.patient_id
        INNER JOIN users pu ON pu.id = pt.user_id
        WHERE b.payment_status IN ('unpaid', 'partial')" . ($patientId !== null ? ' AND b.patient_id = ?' : '') . "
        ORDER BY b.created_at DESC, b.id DESC";
    $bStmt = $pdo->prepare($billSql);
    $bStmt->execute($patientId !== null ? [$patientId] : []);
    $openBills = $bStmt->fetchAll();

    $reqBillId = (int)($_GET['bill_id'] ?? $_GET['invoice_id'] ?? 0);
    $selectedBill = null;
    foreach ($openBills as $b) {
        if ((int)$b['id'] === $reqBillId) {
            $selectedBill = $b;
            break;
        }
    }
    if ($selectedBill === null && !empty($openBills)) {
        $selectedBill = $openBills[0];
    }

    $unbilledAppointments = $isStaff ? $pdo->query(
        "SELECT a.id, a.appointment_code, a.appointment_date, pu.full_name AS patient_name,
                du.full_name AS doctor_name, d.consultation_fee
         FROM appointments a
         INNER JOIN patients pt ON pt.id = a.patient_id
         INNER JOIN users pu ON pu.id = pt.user_id
         INNER JOIN doctors d ON d.id = a.doctor_id
         INNER JOIN users du ON du.id = d.user_id
         LEFT JOIN bills b ON b.appointment_id = a.id
         WHERE b.id IS NULL AND a.status NOT IN ('cancelled', 'rejected')
         ORDER BY a.appointment_date DESC LIMIT 25"
    )->fetchAll() : [];

    $uniqueQrToken    = generate_unique_qr_token();
    $qrClinicUpi      = $clinicUpi;
    $qrClinicPayee    = $clinicPayee;
    $qrCurrencyCode   = $currencyCode;
    $qrCurrencySymbol = $currencySym;
    $qrInvoice        = $selectedBill ? (string)$selectedBill['invoice_number'] : 'CLINIC-PAY';
    $qrAmount         = $selectedBill ? (float)$selectedBill['balance_due'] : 0.0;
    $qrUniqueRef      = $uniqueQrToken;
    $qrSize           = 212;
    $qrPanelMode      = '';
    $defaultMethod    = (string)($availableMethods[0]['code'] ?? ($isStaff ? 'cash' : 'qr_code'));
    ?>

    <?php if (empty($openBills)): ?>
        <div class="card">
            <div class="card-header"><h3 class="card-title">No Outstanding Invoices</h3></div>
            <p class="text-muted">All existing invoices are settled in full.</p>
            <?php if ($isStaff && !empty($unbilledAppointments)): ?>
                <form method="post" class="filter-bar" style="margin-top:12px;">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="generate_invoice_for_appt">
                    <select name="appointment_id" class="form-control" required style="max-width:420px;">
                        <option value="">Select unbilled appointment...</option>
                        <?php foreach ($unbilledAppointments as $ua): ?>
                            <option value="<?= (int)$ua['id'] ?>"><?= e($ua['appointment_code']) ?> — <?= e($ua['patient_name']) ?> (<?= e($ua['doctor_name']) ?> · <?= e(format_currency($ua['consultation_fee'])) ?>)</option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="btn btn-primary">Generate Invoice &amp; Pay</button>
                </form>
            <?php endif; ?>
        </div>
    <?php else: ?>
        <div class="grid-sidebar-form">
            <div class="card">
                <div class="card-header">
                    <h3 class="card-title"><?= $isStaff ? 'Collect Payment' : 'Submit Payment' ?></h3>
                    <span class="badge badge-info mono"><?= e($uniqueQrToken) ?></span>
                </div>
                <div class="alert alert-info" style="margin-bottom:14px;">
                    Online UPI, QR Code, and Net Banking submissions stay <strong>Pending</strong> until verified by authorized staff or a signed gateway webhook. Full card numbers, CVV, and banking passwords are never collected.
                </div>

                <form method="post" autocomplete="off">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="submit_payment">
                    <input type="hidden" name="qr_token" value="<?= e($uniqueQrToken) ?>">
                    <input type="hidden" name="scan_source" id="payScanSourceInput" value="qr_scan">

                    <div class="form-group">
                        <label for="payBillSelect">Select Outstanding Invoice *</label>
                        <select name="bill_id" id="payBillSelect" class="form-control" required>
                            <?php foreach ($openBills as $b): ?>
                                <?php $isSel = $selectedBill && (int)$b['id'] === (int)$selectedBill['id']; ?>
                                <option value="<?= (int)$b['id'] ?>"
                                        data-invoice="<?= e($b['invoice_number']) ?>"
                                        data-remaining="<?= e(number_format((float)$b['balance_due'], 2, '.', '')) ?>"
                                        <?= $isSel ? 'selected' : '' ?>>
                                    <?= e($b['invoice_number']) ?> — <?= e($b['patient_name']) ?> (<?= e($b['appointment_code']) ?>) · Due <?= e(format_currency($b['balance_due'])) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>

                    <div class="form-group">
                        <label for="payAmountInput">Payment Amount (<?= e($currencySym) ?>) *</label>
                        <input type="number" step="0.01" min="1" max="<?= e(number_format((float)$selectedBill['balance_due'], 2, '.', '')) ?>"
                               name="amount" id="payAmountInput" class="form-control tabular-nums"
                               value="<?= e(number_format((float)$selectedBill['balance_due'], 2, '.', '')) ?>" required>
                    </div>

                    <div class="form-group">
                        <label>Payment Method *</label>
                        <div class="payment-method-grid">
                            <?php foreach ($availableMethods as $pm): ?>
                                <?php $code = (string)$pm['code']; ?>
                                <label class="payment-method-card <?= $code === $defaultMethod ? 'is-selected' : '' ?>">
                                    <input type="radio" name="payment_method" value="<?= e($code) ?>" data-method-card <?= $code === $defaultMethod ? 'checked' : '' ?>>
                                    <span><strong><?= e($pm['display_name']) ?></strong><small><?= e($pm['description'] ?? '') ?></small></span>
                                </label>
                            <?php endforeach; ?>
                        </div>
                    </div>

                    <div class="method-subpanel" data-method-panel="cash" hidden>
                        <div class="form-row">
                            <div class="form-group" style="margin-bottom:0;">
                                <label for="cashTenderedInput">Cash Received (<?= e($currencySym) ?>)</label>
                                <input type="number" step="0.01" min="0" id="cashTenderedInput" class="form-control tabular-nums" placeholder="e.g. 1000.00">
                            </div>
                            <div class="form-group" style="margin-bottom:0;">
                                <label>Change to Return</label>
                                <div class="cash-change-box" id="cashChangeOutput"><?= e($currencySym) ?>0.00</div>
                            </div>
                        </div>
                    </div>

                    <div class="method-subpanel" data-method-panel="debit_card,credit_card" hidden>
                        <p class="form-help" style="margin:0 0 10px;">
                            Enter only card network, last 4 digits, and POS/gateway reference — <strong>never</strong> card number, expiry, PIN, or CVV.
                        </p>
                        <div class="form-row">
                            <div class="form-group" style="margin-bottom:0;">
                                <label for="cardBrandInput">Card Network</label>
                                <select name="card_brand" id="cardBrandInput" class="form-control">
                                    <option value="Visa">Visa</option><option value="Mastercard">Mastercard</option>
                                    <option value="RuPay">RuPay</option><option value="Amex">American Express</option>
                                </select>
                            </div>
                            <div class="form-group" style="margin-bottom:0;">
                                <label for="cardLast4Input">Last 4 Digits Only</label>
                                <input type="text" name="card_last4" id="cardLast4Input" maxlength="4" pattern="\d{4}" class="form-control mono" placeholder="4821">
                            </div>
                        </div>
                    </div>

                    <div class="method-subpanel" data-method-panel="net_banking,bank_transfer" hidden>
                        <div class="form-group" style="margin-bottom:0;">
                            <label for="bankNameInput">Bank Name &amp; Transfer Mode</label>
                            <input type="text" name="bank_name" id="bankNameInput" class="form-control" placeholder="e.g. HDFC Net Banking / SBI IMPS">
                            <span class="form-help">Never enter your net banking password or MPIN.</span>
                        </div>
                    </div>

                    <div class="method-subpanel" data-method-panel="upi,qr_code" hidden>
                        <div class="form-group" style="margin-bottom:0;">
                            <label for="payerUpiInput">Your UPI ID (Optional)</label>
                            <input type="text" name="payer_upi" id="payerUpiInput" class="form-control mono" placeholder="e.g. name@okaxis">
                        </div>
                    </div>

                    <div class="form-group" style="margin-top:14px;">
                        <label for="payTxnRefInput" id="payRefLabel">Transaction ID / UTR Reference</label>
                        <input type="text" name="transaction_reference" id="payTxnRefInput" class="form-control mono" placeholder="12-digit UTR, POS approval code, or bank reference">
                        <span class="form-help" id="payRefHint">Duplicate references are automatically blocked to prevent double payment.</span>
                    </div>

                    <div class="form-group">
                        <label for="payNotesInput">Remarks (Optional)</label>
                        <input type="text" name="notes" id="payNotesInput" class="form-control" maxlength="255" placeholder="Optional note">
                    </div>

                    <?php if ($isStaff): ?>
                        <label id="staffVerifiedWrap" class="staff-verify-check">
                            <input type="checkbox" name="staff_verified" value="1">
                            <span>Verified in clinic bank / merchant statement (mark Successful now)</span>
                        </label>
                    <?php endif; ?>

                    <div class="action-group" style="margin-top:16px;">
                        <button type="submit" class="btn btn-primary"><?= $isStaff ? 'Record Payment' : 'Submit Payment for Verification' ?></button>
                        <a href="<?= e(url('payments.php?tab=history')) ?>" class="btn btn-secondary">Cancel</a>
                    </div>
                </form>
            </div>

            <div>
                <div class="card">
                    <div class="card-header">
                        <h3 class="card-title">Unique Payment QR Code</h3>
                        <span class="badge <?= $qrEnabled ? 'badge-success' : 'badge-warning' ?>"><?= $qrEnabled ? 'Active' : 'Disabled' ?></span>
                    </div>
                    <?php if ($qrEnabled): ?>
                        <p class="form-help" style="margin:0 0 8px;">Unique QR token: <strong class="mono"><?= e($uniqueQrToken) ?></strong></p>
                        <?php require __DIR__ . '/includes/payment_methods_ui.php'; ?>
                    <?php else: ?>
                        <div class="alert alert-warning" style="margin:0;">QR Code payments are currently disabled.</div>
                    <?php endif; ?>
                </div>

                <?php if ($isStaff && !empty($unbilledAppointments)): ?>
                    <div class="card" style="margin-top:18px;">
                        <div class="card-header"><h3 class="card-title">Auto-Generate Invoice</h3></div>
                        <form method="post">
                            <?= csrf_field() ?>
                            <input type="hidden" name="action" value="generate_invoice_for_appt">
                            <div class="form-group">
                                <select name="appointment_id" class="form-control" required>
                                    <option value="">Choose unbilled appointment...</option>
                                    <?php foreach ($unbilledAppointments as $ua): ?>
                                        <option value="<?= (int)$ua['id'] ?>"><?= e($ua['appointment_code']) ?> — <?= e($ua['patient_name']) ?> (<?= e(format_currency($ua['consultation_fee'])) ?>)</option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <button type="submit" class="btn btn-sm btn-secondary">Generate Invoice</button>
                        </form>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

<?php elseif ($tab === 'history'): ?>
    <?php
    $totalShown = 0.0;
    foreach ($historyRows as $hr) {
        if ($hr['payment_status'] === 'successful') {
            $totalShown += (float)$hr['amount'];
        }
    }
    $exportQuery = http_build_query(array_filter([
        'tab'       => 'history',
        'q'         => $search ?? '',
        'method'    => $methodF ?? '',
        'status'    => $statusF ?? '',
        'date_from' => $dateFrom ?? '',
        'date_to'   => $dateTo ?? '',
        'export'    => 'csv',
    ]));
    ?>
    <div class="card no-print" style="margin-bottom:18px;">
        <form method="get" class="filter-bar">
            <input type="hidden" name="tab" value="history">
            <input type="text" name="q" value="<?= e($search ?? '') ?>" class="form-control" placeholder="Search receipt, patient, invoice, appt, UTR..." style="min-width:210px;">
            <select name="method" class="form-control">
                <option value="">All Methods</option>
                <?php foreach (payment_method_options() as $k => $lbl): ?>
                    <option value="<?= e($k) ?>" <?= ($methodF ?? '') === $k ? 'selected' : '' ?>><?= e($lbl) ?></option>
                <?php endforeach; ?>
            </select>
            <select name="status" class="form-control">
                <option value="">All Statuses</option>
                <option value="successful" <?= ($statusF ?? '') === 'successful' ? 'selected' : '' ?>>Successful</option>
                <option value="pending" <?= ($statusF ?? '') === 'pending' ? 'selected' : '' ?>>Pending</option>
                <option value="failed" <?= ($statusF ?? '') === 'failed' ? 'selected' : '' ?>>Failed</option>
                <option value="refunded" <?= ($statusF ?? '') === 'refunded' ? 'selected' : '' ?>>Refunded</option>
            </select>
            <input type="date" name="date_from" value="<?= e($dateFrom ?? '') ?>" class="form-control">
            <input type="date" name="date_to" value="<?= e($dateTo ?? '') ?>" class="form-control">
            <button type="submit" class="btn btn-primary">Filter</button>
            <a href="<?= e(url('payments.php?tab=history')) ?>" class="btn btn-secondary">Reset</a>
            <a href="<?= e(url('payments.php?' . $exportQuery)) ?>" class="btn btn-secondary">CSV</a>
        </form>
    </div>

    <div class="card">
        <div class="card-header">
            <h3 class="card-title">Payment Records (<?= count($historyRows) ?>)</h3>
            <span class="badge badge-success tabular-nums">Verified Total: <?= e(format_currency($totalShown)) ?></span>
        </div>
        <div class="table-responsive">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Payment ID</th><th>Patient Name</th><th>Appointment ID</th><th>Invoice Number</th>
                        <th>Payment Date</th><th>Payment Method</th><th class="text-right">Total Amount</th>
                        <th>Payment Status</th><th>Transaction ID</th><th class="no-print text-center">View Receipt</th>
                        <th class="no-print text-center">Download Receipt</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($historyRows)): ?>
                        <tr><td colspan="11" class="text-center text-muted" style="padding:26px;">No payments matched your filter.</td></tr>
                    <?php else: ?>
                        <?php foreach ($historyRows as $hr): ?>
                            <tr>
                                <td class="mono"><strong>#<?= (int)$hr['id'] ?></strong><br><small class="text-muted"><?= e($hr['receipt_number']) ?></small></td>
                                <td><strong><?= e($hr['patient_name']) ?></strong><div class="mono text-muted" style="font-size:11.5px;"><?= e($hr['patient_code']) ?></div></td>
                                <td class="mono"><?= e($hr['appointment_code']) ?><br><small class="text-muted">ID #<?= (int)$hr['appointment_id'] ?></small></td>
                                <td class="mono"><?= e($hr['invoice_number']) ?></td>
                                <td><?= e(format_datetime($hr['payment_date'])) ?></td>
                                <td><?= e(payment_method_label((string)$hr['payment_method'])) ?></td>
                                <td class="text-right tabular-nums"><strong><?= e(format_currency($hr['amount'])) ?></strong></td>
                                <td><span class="badge <?= e(status_badge_class((string)$hr['payment_status'])) ?>"><?= e(status_label((string)$hr['payment_status'])) ?></span></td>
                                <td class="mono"><?= e($hr['transaction_reference'] ?: ($hr['txn_code'] ?? '—')) ?></td>
                                <td class="no-print text-center"><a href="<?= e(url('payments.php?receipt=' . (int)$hr['id'])) ?>" class="btn btn-sm btn-secondary">View</a></td>
                                <td class="no-print text-center"><a href="<?= e(url('payments.php?pdf=' . (int)$hr['id'])) ?>" class="btn btn-sm btn-primary">PDF</a></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

<?php elseif ($tab === 'invoices' && $isStaff): ?>
    <?php
    $missingBills = $pdo->query('SELECT b.id FROM bills b LEFT JOIN invoices i ON i.bill_id = b.id WHERE i.id IS NULL')->fetchAll(PDO::FETCH_COLUMN);
    foreach ($missingBills as $bid) {
        sync_invoice_from_bill($pdo, (int)$bid);
    }

    $appointments = $pdo->query(
        "SELECT a.id, a.appointment_code, pu.full_name AS patient_name, du.full_name AS doctor_name,
                d.consultation_fee, b.invoice_number
         FROM appointments a
         INNER JOIN patients pt ON pt.id = a.patient_id
         INNER JOIN users pu ON pu.id = pt.user_id
         INNER JOIN doctors d ON d.id = a.doctor_id
         INNER JOIN users du ON du.id = d.user_id
         LEFT JOIN bills b ON b.appointment_id = a.id
         WHERE a.status NOT IN ('cancelled', 'rejected')
         ORDER BY a.appointment_date DESC, a.id DESC"
    )->fetchAll();

    $invoices = $pdo->query(
        "SELECT i.*, a.appointment_code, pu.full_name AS patient_name, du.full_name AS doctor_name,
                GREATEST(0, i.patient_payable - i.paid_amount) AS balance_due
         FROM invoices i
         INNER JOIN appointments a ON a.id = i.appointment_id
         INNER JOIN patients pt ON pt.id = i.patient_id
         INNER JOIN users pu ON pu.id = pt.user_id
         LEFT JOIN doctors d ON d.id = i.doctor_id
         LEFT JOIN users du ON du.id = d.user_id
         ORDER BY i.issued_at DESC, i.id DESC"
    )->fetchAll();
    ?>
    <div class="grid-sidebar-form">
        <div class="card">
            <div class="card-header"><h3 class="card-title">Auto-Generate / Update Invoice</h3></div>
            <form method="post" data-billing-calc data-currency="<?= e($currencySym) ?>">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="save_invoice">
                <div class="form-group">
                    <label for="invApptSelect">Appointment *</label>
                    <select name="appointment_id" id="invApptSelect" class="form-control" required>
                        <option value="">Select appointment...</option>
                        <?php foreach ($appointments as $a): ?>
                            <option value="<?= (int)$a['id'] ?>" data-fee="<?= e(number_format((float)$a['consultation_fee'], 2, '.', '')) ?>">
                                <?= e($a['appointment_code']) ?> — <?= e($a['patient_name']) ?> (<?= e($a['doctor_name']) ?>)<?= $a['invoice_number'] ? ' [' . e($a['invoice_number']) . ']' : ' [Unbilled]' ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="form-row">
                    <div class="form-group"><label for="consultation_fee">Consultation (<?= e($currencySym) ?>)</label><input type="number" step="0.01" min="0" name="consultation_fee" id="consultation_fee" class="form-control tabular-nums" value="0.00" data-bill-field></div>
                    <div class="form-group"><label for="lab_charges">Lab (<?= e($currencySym) ?>)</label><input type="number" step="0.01" min="0" name="lab_charges" id="lab_charges" class="form-control tabular-nums" value="0.00" data-bill-field></div>
                </div>
                <div class="form-row">
                    <div class="form-group"><label for="medication_charges">Medication (<?= e($currencySym) ?>)</label><input type="number" step="0.01" min="0" name="medication_charges" id="medication_charges" class="form-control tabular-nums" value="0.00" data-bill-field></div>
                    <div class="form-group"><label for="other_charges">Other (<?= e($currencySym) ?>)</label><input type="number" step="0.01" min="0" name="other_charges" id="other_charges" class="form-control tabular-nums" value="0.00" data-bill-field></div>
                </div>
                <div class="form-row-3">
                    <div class="form-group"><label for="discount_amount">Discount</label><input type="number" step="0.01" min="0" name="discount_amount" id="discount_amount" class="form-control tabular-nums" value="0.00" data-bill-field></div>
                    <div class="form-group"><label for="tax_rate">Tax (%)</label><input type="number" step="0.01" min="0" max="50" name="tax_rate" id="tax_rate" class="form-control tabular-nums" value="<?= e($defaultTax) ?>" data-bill-field></div>
                    <div class="form-group"><label for="insurance_coverage">Insurance</label><input type="number" step="0.01" min="0" name="insurance_coverage" id="insurance_coverage" class="form-control tabular-nums" value="0.00" data-bill-field></div>
                </div>
                <div class="receipt-total-bar" style="margin-bottom:14px;">
                    <div><span class="text-muted" style="font-size:12px;display:block;">Estimated Total</span><strong class="tabular-nums" id="billCalculatedTotal"><?= e($currencySym) ?>0.00</strong></div>
                    <div><span class="text-muted" style="font-size:12px;display:block;">Patient Payable</span><strong class="tabular-nums" id="billCalculatedPayable" style="color:var(--primary);"><?= e($currencySym) ?>0.00</strong></div>
                </div>
                <div class="form-group"><label for="invNotes">Notes</label><input type="text" name="notes" id="invNotes" class="form-control" maxlength="255"></div>
                <button type="submit" class="btn btn-primary" style="width:100%;">Save &amp; Generate Unique Invoice</button>
            </form>
        </div>

        <div class="card">
            <div class="card-header"><h3 class="card-title">All Invoices (<?= count($invoices) ?>)</h3></div>
            <div class="table-responsive">
                <table class="data-table">
                    <thead><tr><th>Invoice #</th><th>Patient &amp; Visit</th><th class="text-right">Total</th><th class="text-right">Payable</th><th class="text-right">Paid</th><th class="text-right">Balance</th><th>Status</th><th class="no-print text-right">Action</th></tr></thead>
                    <tbody>
                        <?php foreach ($invoices as $inv): ?>
                            <tr>
                                <td class="mono"><strong><?= e($inv['invoice_number']) ?></strong><br><small class="text-muted"><?= e(format_date($inv['issued_at'])) ?></small></td>
                                <td><strong><?= e($inv['patient_name']) ?></strong><div class="text-muted" style="font-size:12px;"><?= e($inv['appointment_code']) ?> &middot; <?= e($inv['doctor_name'] ?? '—') ?></div></td>
                                <td class="text-right tabular-nums"><?= e(format_currency($inv['total_amount'])) ?></td>
                                <td class="text-right tabular-nums"><?= e(format_currency($inv['patient_payable'])) ?></td>
                                <td class="text-right tabular-nums text-success-strong"><?= e(format_currency($inv['paid_amount'])) ?></td>
                                <td class="text-right tabular-nums <?= (float)$inv['balance_due'] > 0 ? 'text-danger-strong' : '' ?>"><?= e(format_currency($inv['balance_due'])) ?></td>
                                <td><span class="badge <?= e(status_badge_class((string)$inv['invoice_status'])) ?>"><?= e(status_label((string)$inv['invoice_status'])) ?></span></td>
                                <td class="no-print text-right">
                                    <?php if ((float)$inv['balance_due'] > 0 && $inv['bill_id'] !== null): ?>
                                        <a href="<?= e(url('payments.php?tab=pay&bill_id=' . (int)$inv['bill_id'])) ?>" class="btn btn-sm btn-primary">Pay</a>
                                    <?php else: ?>
                                        <span class="text-muted" style="font-size:12px;">Settled</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

<?php elseif ($tab === 'verify' && $isStaff): ?>
    <?php
    $pendingPayments = $pdo->query(
        "SELECT p.*, b.invoice_number, a.appointment_code, pu.full_name AS patient_name,
                ur.utr_reference, ur.scan_source
         FROM payments p
         INNER JOIN bills b ON b.id = p.bill_id
         INNER JOIN appointments a ON a.id = b.appointment_id
         INNER JOIN patients pt ON pt.id = p.patient_id
         INNER JOIN users pu ON pu.id = pt.user_id
         LEFT JOIN upi_qr_references ur ON ur.payment_id = p.id
         WHERE p.payment_status = 'pending'
         ORDER BY p.payment_date ASC, p.id ASC"
    )->fetchAll();
    $allMethods = $pdo->query('SELECT * FROM payment_methods ORDER BY sort_order ASC, id ASC')->fetchAll();
    ?>
    <div class="card">
        <div class="card-header">
            <h3 class="card-title">Pending Verification Queue (<?= count($pendingPayments) ?>)</h3>
            <span class="badge badge-warning">No Auto-Success</span>
        </div>
        <div class="table-responsive">
            <table class="data-table">
                <thead><tr><th>Payment / Receipt</th><th>Patient &amp; Invoice</th><th>Method</th><th>UTR / QR Token</th><th class="text-right">Amount</th><th>Submitted</th><th class="no-print">Action</th></tr></thead>
                <tbody>
                    <?php if (empty($pendingPayments)): ?>
                        <tr><td colspan="7" class="text-center text-muted" style="padding:26px;">No pending payments require verification.</td></tr>
                    <?php else: ?>
                        <?php foreach ($pendingPayments as $pp): ?>
                            <tr>
                                <td class="mono"><strong>#<?= (int)$pp['id'] ?></strong><br><small class="text-muted"><?= e($pp['receipt_number']) ?></small></td>
                                <td><strong><?= e($pp['patient_name']) ?></strong><div class="mono text-muted" style="font-size:11.5px;"><?= e($pp['invoice_number']) ?> &middot; <?= e($pp['appointment_code']) ?></div></td>
                                <td><?= e(payment_method_label((string)$pp['payment_method'])) ?></td>
                                <td class="mono"><strong><?= e($pp['transaction_reference'] ?: ($pp['utr_reference'] ?? '—')) ?></strong><?php if (!empty($pp['qr_token'])): ?><div class="text-muted" style="font-size:11px;"><?= e($pp['qr_token']) ?></div><?php endif; ?></td>
                                <td class="text-right tabular-nums"><strong><?= e(format_currency($pp['amount'])) ?></strong></td>
                                <td><?= e(format_datetime($pp['payment_date'])) ?></td>
                                <td class="no-print">
                                    <form method="post" class="verify-inline-actions">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="verify_payment">
                                        <input type="hidden" name="payment_id" value="<?= (int)$pp['id'] ?>">
                                        <input type="text" name="verification_notes" class="form-control form-control-sm" placeholder="Bank note" style="min-width:130px;">
                                        <button type="submit" name="decision" value="approve" class="btn btn-sm btn-success">Approve</button>
                                        <button type="submit" name="decision" value="reject" class="btn btn-sm btn-outline-danger">Mark Failed</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <?php if ($role === 'admin'): ?>
        <div class="card" style="margin-top:20px;">
            <div class="card-header"><h3 class="card-title">Payment Methods</h3><span class="badge badge-info">Admin Control</span></div>
            <div class="table-responsive">
                <table class="data-table">
                    <thead><tr><th>Code</th><th>Display Name</th><th>Category</th><th>Verify Req.</th><th>Status</th><th class="no-print text-right">Action</th></tr></thead>
                    <tbody>
                        <?php foreach ($allMethods as $m): ?>
                            <tr>
                                <td class="mono"><?= e($m['code']) ?></td>
                                <td><strong><?= e($m['display_name']) ?></strong></td>
                                <td><?= e(ucfirst((string)$m['category'])) ?></td>
                                <td><?= (int)$m['requires_verification'] === 1 ? 'Yes' : 'No' ?></td>
                                <td><span class="badge <?= (int)$m['is_enabled'] === 1 ? 'badge-success' : 'badge-danger' ?>"><?= (int)$m['is_enabled'] === 1 ? 'Enabled' : 'Disabled' ?></span></td>
                                <td class="no-print text-right">
                                    <form method="post" style="display:inline;">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="toggle_method">
                                        <input type="hidden" name="method_id" value="<?= (int)$m['id'] ?>">
                                        <input type="hidden" name="is_enabled" value="<?= (int)$m['is_enabled'] === 1 ? '0' : '1' ?>">
                                        <button type="submit" class="btn btn-sm <?= (int)$m['is_enabled'] === 1 ? 'btn-outline-danger' : 'btn-success' ?>"><?= (int)$m['is_enabled'] === 1 ? 'Disable' : 'Enable' ?></button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>
<?php endif; ?>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
