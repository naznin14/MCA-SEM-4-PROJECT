<?php
/**
 * Session Logout Handler
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';

send_no_cache_headers();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
}

logout_user();
session_start();
session_regenerate_id(true);
set_flash('info', 'You have been signed out safely.');
redirect('login.php');
