<?php
/**
 * Printable & Downloadable Payment Receipt (Strict Ownership Enforced)
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';
require_login();

$paymentId = (int)($_GET['id'] ?? 0);
if ($paymentId <= 0) {
    set_flash('error', 'Invalid receipt identifier.');
    redirect(role_dashboard_path(current_user_role()));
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
            rb.full_name AS received_by_name,
            vb.full_name AS verified_by_name,
            ur.utr_reference, ur.payee_upi_id, ur.upi_uri
     FROM payments p
     INNER JOIN bills b ON b.id = p.bill_id
     INNER JOIN appointments a ON a.id = b.appointment_id
     INNER JOIN departments dep ON dep.id = a.department_id
     INNER JOIN doctors d ON d.id = a.doctor_id
     INNER JOIN users du ON du.id = d.user_id
     INNER JOIN patients pt ON pt.id = p.patient_id
     INNER JOIN users pu ON pu.id = pt.user_id
     LEFT JOIN users rb ON rb.id = p.received_by_user_id
     LEFT JOIN users vb ON vb.id = p.verified_by_user_id
     LEFT JOIN upi_qr_references ur ON ur.payment_id = p.id
     WHERE p.id = ? LIMIT 1'
);
$stmt->execute([$paymentId]);
$r = $stmt->fetch();

if (!$r) {
    set_flash('error', 'Payment receipt not found.');
    redirect(role_dashboard_path(current_user_role()));
}

// Strict ownership enforcement: patients can ONLY view their own receipts
$role = current_user_role();
if ($role === 'patient' && (int)$r['patient_user_id'] !== current_user_id()) {
    set_flash('error', 'Access denied: you can only view your own payment receipts.');
    redirect('patient/billing.php');
}
if ($role === 'doctor') {
    set_flash('error', 'Access denied: receipts are managed by billing staff and patients.');
    redirect('doctor/dashboard.php');
}

// Standalone downloadable HTML receipt
if (isset($_GET['download']) && $_GET['download'] === '1') {
    $safeFile = preg_replace('/[^A-Za-z0-9\-_]/', '', (string)$r['receipt_number']) ?: 'receipt';
    header('Content-Type: text/html; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $safeFile . '.html"');
    $clinicName = get_clinic_setting('clinic_name', APP_NAME, $pdo);
    $clinicAddr = get_clinic_setting('clinic_address', CLINIC_ADDRESS, $pdo);
    $clinicPhone = get_clinic_setting('clinic_phone', CLINIC_PHONE, $pdo);
    $payable = (float)($r['patient_payable'] > 0 || $r['insurance_coverage'] > 0 ? $r['patient_payable'] : $r['total_amount']);
    $remaining = max(0.0, $payable - (float)$r['paid_amount']);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>' . e($safeFile) . '</title>';
    echo '<style>body{font-family:system-ui,sans-serif;max-width:740px;margin:28px auto;padding:24px;border:1px solid #cbd5e1;color:#0f172a;}h1{margin:0;color:#0369a1;}table{width:100%;border-collapse:collapse;margin-top:16px;}th,td{padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;}.right{text-align:right;}.badge{display:inline-block;padding:3px 8px;border-radius:4px;background:#e0f2fe;font-size:12px;font-weight:700;}</style></head><body>';
    echo '<h1>' . e($clinicName) . '</h1><p>' . e($clinicAddr) . ' &middot; ' . e($clinicPhone) . '</p><hr>';
    echo '<h2>Payment Receipt: ' . e($r['receipt_number']) . ' <span class="badge">' . e(status_label((string)$r['payment_status'])) . '</span></h2>';
    echo '<p><strong>Patient:</strong> ' . e($r['patient_name']) . ' (' . e($r['patient_code']) . ')<br>';
    echo '<strong>Invoice:</strong> ' . e($r['invoice_number']) . ' | <strong>Appointment:</strong> ' . e($r['appointment_code']) . '<br>';
    echo '<strong>Department:</strong> ' . e($r['department_name']) . ' | <strong>Doctor:</strong> ' . e($r['doctor_name']) . '</p>';
    echo '<table><tr><th>Item</th><th class="right">Amount</th></tr>';
    echo '<tr><td>Consultation Fee</td><td class="right">' . e(format_currency($r['consultation_fee'])) . '</td></tr>';
    echo '<tr><td>Lab Charges</td><td class="right">' . e(format_currency($r['lab_charges'])) . '</td></tr>';
    echo '<tr><td>Medication Charges</td><td class="right">' . e(format_currency($r['medication_charges'])) . '</td></tr>';
    echo '<tr><td>Other Charges</td><td class="right">' . e(format_currency($r['other_charges'])) . '</td></tr>';
    echo '<tr><td>Discount</td><td class="right">-' . e(format_currency($r['discount_amount'])) . '</td></tr>';
    echo '<tr><td>Tax (' . e((string)$r['tax_rate']) . '%)</td><td class="right">' . e(format_currency($r['tax_amount'])) . '</td></tr>';
    echo '<tr><td>Insurance Coverage</td><td class="right">-' . e(format_currency($r['insurance_coverage'])) . '</td></tr>';
    echo '<tr><th>Patient Payable</th><th class="right">' . e(format_currency($payable)) . '</th></tr>';
    echo '<tr><th>Amount Paid (This Receipt)</th><th class="right">' . e(format_currency($r['amount'])) . '</th></tr>';
    echo '<tr><td>Payment Method</td><td class="right">' . e(payment_method_label((string)$r['payment_method'])) . '</td></tr>';
    echo '<tr><td>Transaction / UTR Reference</td><td class="right">' . e($r['transaction_reference'] ?? '—') . '</td></tr>';
    echo '<tr><td>Remaining Invoice Balance</td><td class="right">' . e(format_currency($remaining)) . '</td></tr></table>';
    echo '<p style="margin-top:20px;font-size:12px;color:#475569;">Date: ' . e(format_datetime($r['payment_date'])) . ' | Verified By: ' . e($r['verified_by_name'] ?? 'Pending Verification') . '</p></body></html>';
    exit;
}

$clinicName  = get_clinic_setting('clinic_name', APP_NAME, $pdo);
$clinicAddr  = get_clinic_setting('clinic_address', CLINIC_ADDRESS, $pdo);
$clinicPhone = get_clinic_setting('clinic_phone', CLINIC_PHONE, $pdo);
$clinicEmail = get_clinic_setting('clinic_email', CLINIC_EMAIL, $pdo);
$payable     = (float)($r['patient_payable'] > 0 || $r['insurance_coverage'] > 0 ? $r['patient_payable'] : $r['total_amount']);
$remaining   = max(0.0, $payable - (float)$r['paid_amount']);
$backUrl     = $role === 'admin' ? 'admin/manage_billing.php' : ($role === 'receptionist' ? 'receptionist/payments.php' : 'patient/billing.php');

$pageTitle    = 'Payment Receipt';
$pageSubtitle = $r['receipt_number'];
$activeNav    = $role === 'patient' ? 'billing' : 'payments';
require_once __DIR__ . '/includes/header.php';
?>

<div class="action-group no-print" style="margin-bottom:16px;">
    <a href="<?= e(url($backUrl)) ?>" class="btn btn-secondary">&larr; Back to Payments</a>
    <button type="button" class="btn btn-primary" data-print>Print Receipt</button>
    <a href="<?= e(url('payments.php?pdf=' . $paymentId)) ?>" class="btn btn-success">Download PDF Receipt</a>
    <a href="<?= e(url('receipt.php?id=' . $paymentId . '&download=1')) ?>" class="btn btn-secondary">Download HTML</a>
</div>

<div class="receipt-sheet">
    <div class="receipt-head">
        <div>
            <h2 style="margin:0 0 4px;font-size:22px;color:var(--primary);"><?= e($clinicName) ?></h2>
            <p class="text-muted" style="margin:0;font-size:13px;"><?= e($clinicAddr) ?></p>
            <p class="text-muted" style="margin:2px 0 0;font-size:13px;"><?= e($clinicPhone) ?> &middot; <?= e($clinicEmail) ?></p>
        </div>
        <div style="text-align:right;">
            <p style="margin:0;font-size:12px;color:var(--text-muted);font-weight:700;">OFFICIAL RECEIPT</p>
            <p class="mono" style="margin:2px 0 6px;font-size:18px;font-weight:700;"><?= e($r['receipt_number']) ?></p>
            <span class="badge <?= e(status_badge_class((string)$r['payment_status'])) ?>"><?= e(status_label((string)$r['payment_status'])) ?></span>
        </div>
    </div>

    <div class="detail-list">
        <div class="detail-item">
            <strong>Patient</strong>
            <span><?= e($r['patient_name']) ?> <small class="mono text-muted">(<?= e($r['patient_code']) ?>)</small></span>
        </div>
        <div class="detail-item">
            <strong>Invoice &amp; Appointment</strong>
            <span class="mono"><?= e($r['invoice_number']) ?> &middot; <?= e($r['appointment_code']) ?></span>
        </div>
        <div class="detail-item">
            <strong>Department &amp; Doctor</strong>
            <span><?= e($r['department_name']) ?> &mdash; <?= e($r['doctor_name']) ?></span>
        </div>
        <div class="detail-item">
            <strong>Payment Date</strong>
            <span><?= e(format_datetime($r['payment_date'])) ?></span>
        </div>
        <div class="detail-item">
            <strong>Payment Method</strong>
            <span><?= e(payment_method_label((string)$r['payment_method'])) ?></span>
        </div>
        <div class="detail-item">
            <strong>Transaction / UTR Reference</strong>
            <span class="mono"><?= e($r['transaction_reference'] ?? '—') ?></span>
        </div>
        <div class="detail-item">
            <strong>Recorded By</strong>
            <span><?= e($r['received_by_name'] ?? 'Patient Self-Submission') ?></span>
        </div>
        <div class="detail-item">
            <strong>Verification Status</strong>
            <span><?= e($r['verified_by_name'] ? ('Verified by ' . $r['verified_by_name']) : ($r['payment_status'] === 'pending' ? 'Pending manual verification' : '—')) ?></span>
        </div>
    </div>

    <table class="data-table" style="border:1px solid var(--border-color);margin-top:10px;">
        <thead>
            <tr>
                <th>Charge Breakdown</th>
                <th class="text-right">Amount</th>
            </tr>
        </thead>
        <tbody>
            <tr><td>Consultation Fee</td><td class="text-right tabular-nums"><?= e(format_currency($r['consultation_fee'])) ?></td></tr>
            <tr><td>Lab Charges</td><td class="text-right tabular-nums"><?= e(format_currency($r['lab_charges'])) ?></td></tr>
            <tr><td>Medication Charges</td><td class="text-right tabular-nums"><?= e(format_currency($r['medication_charges'])) ?></td></tr>
            <tr><td>Other Charges</td><td class="text-right tabular-nums"><?= e(format_currency($r['other_charges'])) ?></td></tr>
            <tr><td>Discount</td><td class="text-right tabular-nums">-<?= e(format_currency($r['discount_amount'])) ?></td></tr>
            <tr><td>Tax (<?= e((string)$r['tax_rate']) ?>%)</td><td class="text-right tabular-nums"><?= e(format_currency($r['tax_amount'])) ?></td></tr>
            <tr><td>Insurance Coverage</td><td class="text-right tabular-nums">-<?= e(format_currency($r['insurance_coverage'])) ?></td></tr>
            <tr><td><strong>Net Patient Payable</strong></td><td class="text-right tabular-nums"><strong><?= e(format_currency($payable)) ?></strong></td></tr>
        </tbody>
    </table>

    <div class="receipt-total-bar">
        <div>
            <span class="text-muted" style="font-size:12.5px;display:block;">Amount On This Receipt</span>
            <strong class="tabular-nums" style="font-size:20px;color:var(--primary);"><?= e(format_currency($r['amount'])) ?></strong>
        </div>
        <div>
            <span class="text-muted" style="font-size:12.5px;display:block;">Total Verified Paid</span>
            <strong class="tabular-nums" style="font-size:18px;"><?= e(format_currency($r['paid_amount'])) ?></strong>
        </div>
        <div>
            <span class="text-muted" style="font-size:12.5px;display:block;">Remaining Invoice Balance</span>
            <strong class="tabular-nums" style="font-size:18px;"><?= e(format_currency($remaining)) ?></strong>
        </div>
    </div>

    <?php if (!empty($r['notes']) || !empty($r['verification_notes'])): ?>
        <p class="form-help" style="margin-top:14px;">
            <?php if (!empty($r['verification_notes'])): ?><strong>Verification Note:</strong> <?= e($r['verification_notes']) ?><br><?php endif; ?>
            <?php if (!empty($r['notes'])): ?><strong>Remarks:</strong> <?= e($r['notes']) ?><?php endif; ?>
        </p>
    <?php endif; ?>
</div>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
