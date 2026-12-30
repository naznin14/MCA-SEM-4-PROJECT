<?php
/**
 * Forgot Password — Two-Step Identity Verification & Cryptographic Reset
 * Supports Admin, Doctor, Receptionist, and Patient accounts offline on XAMPP + MySQL.
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/auth_ui.php';

send_no_cache_headers();

if (is_logged_in()) {
    redirect(role_dashboard_path(current_user_role()));
}

if (isset($_GET['restart']) && $_GET['restart'] === '1') {
    unset(
        $_SESSION['pw_reset_user_id'],
        $_SESSION['pw_reset_token'],
        $_SESSION['pw_reset_name'],
        $_SESSION['pw_reset_role'],
        $_SESSION['pw_reset_identifier']
    );
    redirect('forgot_password.php');
}

$error = '';
$identifier = trim((string)($_GET['identifier'] ?? $_SESSION['pw_reset_identifier'] ?? ''));
$phone      = '';

$activeResetUserId = (int)($_SESSION['pw_reset_user_id'] ?? 0);
$activeResetToken  = (string)($_SESSION['pw_reset_token'] ?? '');
$verifiedStep      = ($activeResetUserId > 0 && $activeResetToken !== '' && verify_password_reset_token($pdo, $activeResetUserId, $activeResetToken) !== null);

if (!$verifiedStep && ($activeResetUserId > 0 || $activeResetToken !== '')) {
    unset(
        $_SESSION['pw_reset_user_id'],
        $_SESSION['pw_reset_token'],
        $_SESSION['pw_reset_name'],
        $_SESSION['pw_reset_role'],
        $_SESSION['pw_reset_identifier']
    );
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $step = (string)($_POST['step'] ?? 'verify_identity');

    if ($step === 'verify_identity') {
        $identifier = trim((string)($_POST['identifier'] ?? ''));
        $phone      = trim((string)($_POST['phone'] ?? ''));

        $result = initiate_password_reset($pdo, $identifier, $phone);
        if (!$result['ok']) {
            $error = $result['error'];
        } else {
            $_SESSION['pw_reset_user_id']    = (int)$result['user_id'];
            $_SESSION['pw_reset_token']      = (string)$result['token'];
            $_SESSION['pw_reset_name']       = (string)$result['full_name'];
            $_SESSION['pw_reset_role']       = (string)$result['role'];
            $_SESSION['pw_reset_identifier'] = $identifier;
            $verifiedStep = true;
        }
    } elseif ($step === 'complete_reset') {
        $newPassword     = (string)($_POST['new_password'] ?? '');
        $confirmPassword = (string)($_POST['confirm_password'] ?? '');

        $sessionUserId = (int)($_SESSION['pw_reset_user_id'] ?? 0);
        $sessionToken  = (string)($_SESSION['pw_reset_token'] ?? '');

        $res = complete_password_reset($pdo, $sessionUserId, $sessionToken, $newPassword, $confirmPassword);
        if (!$res['ok']) {
            $error = $res['error'];
            $verifiedStep = verify_password_reset_token($pdo, $sessionUserId, $sessionToken) !== null;
        } else {
            $savedIdentifier = (string)($_SESSION['pw_reset_identifier'] ?? '');
            unset(
                $_SESSION['pw_reset_user_id'],
                $_SESSION['pw_reset_token'],
                $_SESSION['pw_reset_name'],
                $_SESSION['pw_reset_role'],
                $_SESSION['pw_reset_identifier']
            );
            set_flash('success', 'Your password has been reset securely. Please sign in with your new password.');
            redirect('login.php' . ($savedIdentifier !== '' ? '?identifier=' . urlencode($savedIdentifier) : ''));
        }
    }
}

$flashes = get_flashes();
render_auth_page_start('Forgot Password', 'Offline Password Recovery', 'unified', false);
?>
    <?php foreach ($flashes as $flash): ?>
        <?php $fType = in_array($flash['type'], ['success', 'error', 'warning', 'info'], true) ? $flash['type'] : 'info'; ?>
        <div class="alert alert-<?= e($fType) ?>" style="margin-bottom:14px;">
            <span><?= e($flash['message']) ?></span>
            <button type="button" class="alert-close" aria-label="Dismiss alert">&times;</button>
        </div>
    <?php endforeach; ?>

    <?php if ($error !== ''): ?>
        <div class="alert alert-error" style="margin-bottom:14px;">
            <span><?= e($error) ?></span>
        </div>
    <?php endif; ?>

    <?php if (!$verifiedStep): ?>
        <h1 class="auth-title">Reset your password</h1>
        <p class="auth-subtitle">Step 1 of 2: Verify your registered username or email and phone number.</p>

        <form method="post" action="<?= e(url('forgot_password.php')) ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="step" value="verify_identity">

            <div class="form-group">
                <label class="form-label" for="fpIdentifier">Username or Email *</label>
                <input type="text" id="fpIdentifier" name="identifier" class="form-control" value="<?= e($identifier) ?>" placeholder="Enter your username or email" required>
            </div>

            <div class="form-group">
                <label class="form-label" for="fpPhone">Registered Phone Number *</label>
                <input type="text" id="fpPhone" name="phone" class="form-control" value="<?= e($phone) ?>" placeholder="e.g. +1-555-0101" required>
                <p class="form-help">Works completely offline by matching your stored account phone number before issuing a 15-minute reset token.</p>
            </div>

            <button type="submit" class="btn btn-primary" style="width:100%;margin-top:4px;">Verify Identity &amp; Continue</button>
        </form>
    <?php else: ?>
        <h1 class="auth-title">Create a new password</h1>
        <p class="auth-subtitle">
            Step 2 of 2: Verified <strong><?= e((string)($_SESSION['pw_reset_name'] ?? 'User')) ?></strong>
            (<?= e(ucfirst((string)($_SESSION['pw_reset_role'] ?? 'account'))) ?>).
        </p>

        <form method="post" action="<?= e(url('forgot_password.php')) ?>">
            <?= csrf_field() ?>
            <input type="hidden" name="step" value="complete_reset">

            <div class="form-group">
                <label class="form-label" for="fpNewPassword">New Password *</label>
                <?= render_password_input('fpNewPassword', 'new_password', 'Create a strong password', true, 'minlength="8" autocomplete="new-password" data-pw-strength="fpStrengthMeter"') ?>
                <?= render_password_strength_meter('fpStrengthMeter') ?>
            </div>

            <div class="form-group">
                <label class="form-label" for="fpConfirmPassword">Confirm New Password *</label>
                <?= render_password_input('fpConfirmPassword', 'confirm_password', 'Re-enter new password', true, 'minlength="8" autocomplete="new-password" data-pw-confirm="fpNewPassword" data-pw-match-note="fpMatchNote"') ?>
                <div id="fpMatchNote" class="pw-match-note"></div>
            </div>

            <button type="submit" class="btn btn-primary" style="width:100%;margin-top:4px;">Save New Password</button>
        </form>

        <div style="margin-top:12px;">
            <a href="<?= e(url('forgot_password.php?restart=1')) ?>" class="btn btn-sm btn-secondary">&larr; Verify a different account</a>
        </div>
    <?php endif; ?>

    <div class="auth-foot-links">
        <a href="<?= e(url('login.php')) ?>">&larr; Back to Sign In</a>
        <a href="<?= e(url('patient/register.php')) ?>" style="font-weight:600;">Create Patient Account &rarr;</a>
    </div>
<?php
render_auth_page_end();
