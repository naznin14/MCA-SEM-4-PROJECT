<?php
/**
 * Public Patient Self-Registration Page
 * Note: Doctor, Receptionist, and Admin accounts are created by the Clinic Administrator.
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/auth_ui.php';

send_no_cache_headers();

if (is_logged_in()) {
    redirect(role_dashboard_path(current_user_role()));
}

$errors = [];
$form = [
    'full_name'               => '',
    'username'                => '',
    'email'                   => '',
    'phone'                   => '',
    'date_of_birth'           => '',
    'gender'                  => '',
    'blood_group'             => '',
    'address'                 => '',
    'emergency_contact_name'  => '',
    'emergency_contact_phone' => '',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    foreach (array_keys($form) as $field) {
        $form[$field] = trim((string)($_POST[$field] ?? ''));
    }
    $password        = (string)($_POST['password'] ?? '');
    $confirmPassword = (string)($_POST['confirm_password'] ?? '');

    if ($form['full_name'] === '' || strlen($form['full_name']) < 2) {
        $errors[] = 'Full name must be at least 2 characters.';
    }
    if (!preg_match('/^[a-zA-Z0-9._-]{3,30}$/', $form['username'])) {
        $errors[] = 'Username must be 3–30 characters using letters, numbers, dots, underscores, or hyphens.';
    }
    if (!filter_var($form['email'], FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid email address.';
    }
    if (normalize_phone($form['phone']) === '') {
        $errors[] = 'A valid phone number is required.';
    }
    if ($form['date_of_birth'] !== '' && $form['date_of_birth'] > date('Y-m-d')) {
        $errors[] = 'Date of birth cannot be in the future.';
    }
    if ($form['gender'] !== '' && !in_array($form['gender'], ['Male', 'Female', 'Other'], true)) {
        $errors[] = 'Invalid gender selection.';
    }
    $validBlood = ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'];
    if ($form['blood_group'] !== '' && !in_array($form['blood_group'], $validBlood, true)) {
        $errors[] = 'Invalid blood group selection.';
    }

    $pwStrength = validate_password_strength($password);
    if (!$pwStrength['valid']) {
        $errors[] = $pwStrength['errors'][0];
    }
    if ($password !== $confirmPassword) {
        $errors[] = 'Password and confirm password do not match.';
    }

    if (empty($errors)) {
        $emailCheck = $pdo->prepare('SELECT id FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1');
        $emailCheck->execute([$form['email']]);
        if ($emailCheck->fetch()) {
            $errors[] = 'An account with this email address is already registered.';
        }

        $userCheck = $pdo->prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1');
        $userCheck->execute([$form['username']]);
        if ($userCheck->fetch()) {
            $errors[] = 'This username is already taken. Please choose another username.';
        }
    }

    if (empty($errors)) {
        try {
            $pdo->beginTransaction();

            $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            $userStmt = $pdo->prepare("INSERT INTO users (username, full_name, email, password_hash, role, phone, status) VALUES (?, ?, ?, ?, 'patient', ?, 'active')");
            $userStmt->execute([
                strtolower($form['username']),
                $form['full_name'],
                strtolower($form['email']),
                $passwordHash,
                $form['phone'],
            ]);
            $userId = (int)$pdo->lastInsertId();

            $patientCode = generate_unique_code($pdo, 'patients', 'patient_code', 'PAT');
            $patStmt = $pdo->prepare('INSERT INTO patients (user_id, patient_code, date_of_birth, gender, blood_group, address, emergency_contact_name, emergency_contact_phone) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
            $patStmt->execute([
                $userId,
                $patientCode,
                $form['date_of_birth'] !== '' ? $form['date_of_birth'] : null,
                $form['gender'] !== '' ? $form['gender'] : null,
                $form['blood_group'] !== '' ? $form['blood_group'] : null,
                $form['address'] !== '' ? $form['address'] : null,
                $form['emergency_contact_name'] !== '' ? $form['emergency_contact_name'] : null,
                $form['emergency_contact_phone'] !== '' ? $form['emergency_contact_phone'] : null,
            ]);

            $pdo->commit();

            login_user($pdo, [
                'id'        => $userId,
                'full_name' => $form['full_name'],
                'email'     => strtolower($form['email']),
                'role'      => 'patient',
            ]);

            set_flash('success', "Patient account created! Your Patient ID is {$patientCode}.");
            redirect('patient/dashboard.php');
        } catch (Throwable $ex) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('Patient registration failed: ' . $ex->getMessage());
            $errors[] = 'Unable to create your account right now. Please try again.';
        }
    }
}

render_auth_page_start('Patient Registration', 'Patient Self-Registration', 'register', true);
?>
    <h1 class="auth-title">Create your patient account</h1>
    <p class="auth-subtitle">Register as a patient to book specialist appointments and view medical records and prescriptions.</p>

    <div class="alert alert-info" style="margin-bottom:16px;">
        <span><strong>Doctor &amp; Staff Onboarding:</strong> Physician and receptionist accounts are provisioned exclusively by the Clinic Administrator via the Admin Portal.</span>
    </div>

    <?php if (!empty($errors)): ?>
        <div class="alert alert-error" style="margin-bottom:16px;">
            <div>
                <?php foreach ($errors as $err): ?>
                    <div><?= e($err) ?></div>
                <?php endforeach; ?>
            </div>
        </div>
    <?php endif; ?>

    <form method="post" action="<?= e(url('register.php')) ?>">
        <?= csrf_field() ?>

        <div class="form-row">
            <div class="form-group">
                <label class="form-label" for="full_name">Full Name *</label>
                <input type="text" id="full_name" name="full_name" class="form-control" value="<?= e($form['full_name']) ?>" placeholder="e.g. Daniel Cooper" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="username">Choose Username *</label>
                <input type="text" id="username" name="username" class="form-control" value="<?= e($form['username']) ?>" placeholder="e.g. daniel.cooper" required>
            </div>
        </div>

        <div class="form-row">
            <div class="form-group">
                <label class="form-label" for="email">Email Address *</label>
                <input type="email" id="email" name="email" class="form-control" value="<?= e($form['email']) ?>" placeholder="name@example.com" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="phone">Phone Number *</label>
                <input type="text" id="phone" name="phone" class="form-control" value="<?= e($form['phone']) ?>" placeholder="+1-555-0199" required>
            </div>
        </div>

        <div class="form-row-3">
            <div class="form-group">
                <label class="form-label" for="date_of_birth">Date of Birth</label>
                <input type="date" id="date_of_birth" name="date_of_birth" class="form-control" value="<?= e($form['date_of_birth']) ?>" max="<?= e(date('Y-m-d')) ?>">
            </div>
            <div class="form-group">
                <label class="form-label" for="gender">Gender</label>
                <select id="gender" name="gender" class="form-control">
                    <option value="">Select...</option>
                    <?php foreach (['Male', 'Female', 'Other'] as $g): ?>
                        <option value="<?= e($g) ?>" <?= $form['gender'] === $g ? 'selected' : '' ?>><?= e($g) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="form-group">
                <label class="form-label" for="blood_group">Blood Group</label>
                <select id="blood_group" name="blood_group" class="form-control">
                    <option value="">Unknown / Select...</option>
                    <?php foreach (['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'] as $bg): ?>
                        <option value="<?= e($bg) ?>" <?= $form['blood_group'] === $bg ? 'selected' : '' ?>><?= e($bg) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>

        <div class="form-group">
            <label class="form-label" for="address">Residential Address</label>
            <input type="text" id="address" name="address" class="form-control" value="<?= e($form['address']) ?>" placeholder="Street, City">
        </div>

        <div class="form-row">
            <div class="form-group">
                <label class="form-label" for="emergency_contact_name">Emergency Contact Name</label>
                <input type="text" id="emergency_contact_name" name="emergency_contact_name" class="form-control" value="<?= e($form['emergency_contact_name']) ?>">
            </div>
            <div class="form-group">
                <label class="form-label" for="emergency_contact_phone">Emergency Contact Phone</label>
                <input type="text" id="emergency_contact_phone" name="emergency_contact_phone" class="form-control" value="<?= e($form['emergency_contact_phone']) ?>">
            </div>
        </div>

        <div class="form-row">
            <div class="form-group">
                <label class="form-label" for="password">Choose Password *</label>
                <?= render_password_input('password', 'password', 'Create a strong password', true, 'minlength="8" autocomplete="new-password" data-pw-strength="regStrengthMeter"') ?>
                <?= render_password_strength_meter('regStrengthMeter') ?>
            </div>
            <div class="form-group">
                <label class="form-label" for="confirm_password">Confirm Password *</label>
                <?= render_password_input('confirm_password', 'confirm_password', 'Re-enter your password', true, 'minlength="8" autocomplete="new-password" data-pw-confirm="password" data-pw-match-note="regMatchNote"') ?>
                <div id="regMatchNote" class="pw-match-note"></div>
            </div>
        </div>

        <button type="submit" class="btn btn-primary" style="width:100%;margin-top:6px;">Complete Patient Registration</button>
    </form>

    <div class="auth-foot-links">
        <span style="color:#64748b;">Already have an account?</span>
        <a href="<?= e(url('patient/login.php')) ?>" style="font-weight:600;">Patient Sign In &rarr;</a>
    </div>
<?php
render_auth_page_end();
