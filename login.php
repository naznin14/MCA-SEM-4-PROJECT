<?php
/**
 * Unified Account Login Page (Routes All 4 Roles to Their Respective Dashboards)
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/auth_ui.php';

send_no_cache_headers();

if (is_logged_in()) {
    redirect(role_dashboard_path(current_user_role()));
}

if (($_GET['mode'] ?? '') === 'set_password') {
    redirect('forgot_password.php');
}

$error = '';
$identifier = trim((string)($_GET['identifier'] ?? ''));

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $identifier = trim((string)($_POST['identifier'] ?? ''));
    $password   = (string)($_POST['password'] ?? '');

    $auth = authenticate_portal_user($pdo, $identifier, $password, null);
    if (!$auth['ok']) {
        $error = $auth['error'];
    } else {
        $user = $auth['user'];
        set_flash('success', 'Welcome back, ' . $user['full_name'] . '.');
        redirect(role_dashboard_path((string)$user['role']));
    }
}

render_portal_login_page([
    'portal_key'    => 'unified',
    'portal_badge'  => 'All Portals Sign In',
    'heading'       => 'Sign in to your account',
    'subtitle'      => 'Enter your username or email and password to automatically open your role dashboard.',
    'form_action'   => 'login.php',
    'submit_label'  => 'Sign In',
    'identifier'    => $identifier,
    'error'         => $error,
    'flashes'       => get_flashes(),
    'demo_accounts' => [
        ['role' => 'Admin',        'identifier' => 'admin@cliniccare.local',     'password' => 'Admin@123'],
        ['role' => 'Doctor',       'identifier' => 'dr.sarah@cliniccare.local',  'password' => 'Doctor@123'],
        ['role' => 'Receptionist', 'identifier' => 'reception@cliniccare.local', 'password' => 'Reception@123'],
        ['role' => 'Patient',      'identifier' => 'patient@cliniccare.local',   'password' => 'Patient@123'],
    ],
]);
