<?php
/**
 * Public Clinic Landing Page — MediCare Clinic System
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';

$currentUser = current_user();

$departments = $pdo->query("
    SELECT id, name, code, description, consultation_fee
    FROM departments
    WHERE status = 'active'
    ORDER BY name ASC
")->fetchAll();

$doctors = $pdo->query("
    SELECT d.id, u.full_name, d.specialization, d.qualification, d.experience_years, d.consultation_fee, d.room_number, dep.name AS department_name
    FROM doctors d
    INNER JOIN users u ON u.id = d.user_id
    INNER JOIN departments dep ON dep.id = d.department_id
    WHERE u.status = 'active' AND d.status = 'available'
    ORDER BY dep.name ASC, u.full_name ASC
")->fetchAll();

$stats = [
    'departments' => count($departments),
    'doctors'     => count($doctors),
    'patients'    => (int)$pdo->query('SELECT COUNT(*) FROM patients')->fetchColumn(),
];
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e(APP_NAME) ?> — <?= e(APP_TAGLINE) ?></title>
    <link rel="stylesheet" href="<?= e(url('assets/css/style.css')) ?>">
    <link rel="stylesheet" href="<?= e(url('assets/css/responsive.css')) ?>">
</head>
<body id="top">
<header class="public-header">
    <div class="public-nav-inner">
        <a href="<?= e(url('index.php')) ?>" class="public-brand">
            <img src="<?= e(url('assets/images/clinic-logo.svg')) ?>" alt="<?= e(APP_NAME) ?>" width="34" height="34">
            <span><?= e(APP_NAME) ?></span>
        </a>

        <nav class="public-links" id="publicNavLinks" aria-label="Main navigation">
            <a href="#portals">Portals</a>
            <a href="#departments">Departments</a>
            <a href="#doctors">Specialists</a>
            <a href="#visit-info">Visit Info</a>
        </nav>

        <div class="public-nav-actions">
            <div class="action-group">
                <?php if ($currentUser): ?>
                    <a href="<?= e(url(role_dashboard_path($currentUser['role']))) ?>" class="btn btn-primary btn-sm">My Dashboard</a>
                    <a href="<?= e(url('logout.php')) ?>" class="btn btn-secondary btn-sm">Sign Out</a>
                <?php else: ?>
                    <a href="<?= e(url('patient/register.php')) ?>" class="btn btn-secondary btn-sm">Register</a>
                    <a href="<?= e(url('login.php')) ?>" class="btn btn-primary btn-sm">Sign In</a>
                <?php endif; ?>
            </div>
            <button type="button" class="public-mobile-toggle" id="publicNavToggle" aria-expanded="false" aria-controls="publicNavLinks" aria-label="Toggle navigation menu">
                <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
            </button>
        </div>
    </div>
</header>

<section class="public-hero">
    <div class="public-hero-inner">
        <div>
            <p class="hero-kicker">Outpatient Care &amp; Clinic Operations</p>
            <h1 class="hero-title">Compassionate Care &amp; Effortless Clinic Appointments</h1>
            <p class="hero-desc">
                Schedule visits with our medical specialists in real time, review transparent consultation fees, and access your digital medical records, prescriptions, and payment receipts in one unified clinic portal.
            </p>
            <div class="hero-actions">
                <?php if ($currentUser): ?>
                    <a href="<?= e(url(role_dashboard_path($currentUser['role']))) ?>" class="btn btn-primary">Open My Dashboard</a>
                <?php else: ?>
                    <a href="<?= e(url('patient/register.php')) ?>" class="btn btn-primary">Book an Appointment</a>
                    <a href="<?= e(url('login.php')) ?>" class="btn btn-secondary">Sign In to Portal</a>
                <?php endif; ?>
            </div>
            <div class="hero-metrics">
                <div class="hero-metric">
                    <strong class="tabular-nums"><?= $stats['departments'] ?></strong>
                    <span>Medical Departments</span>
                </div>
                <div class="hero-metric">
                    <strong class="tabular-nums"><?= $stats['doctors'] ?></strong>
                    <span>Available Specialists</span>
                </div>
                <div class="hero-metric">
                    <strong class="tabular-nums"><?= $stats['patients'] ?>+</strong>
                    <span>Patients Cared For</span>
                </div>
            </div>
        </div>

        <div id="visit-info">
            <div class="card hero-guide-card" style="margin-bottom:0;">
                <div class="card-header">
                    <div style="display:flex;align-items:center;gap:10px;">
                        <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="#1d4ed8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 6v6l4 2"/><circle cx="12" cy="12" r="10"/></svg>
                        <h2 class="card-title">Clinic Hours &amp; Patient Guide</h2>
                    </div>
                    <span class="badge badge-success">Open Mon – Sat</span>
                </div>
                <div class="card-body hero-guide-list">
                    <div class="hero-guide-item">
                        <strong>Consultation Hours</strong>
                        <span>Monday – Saturday: 8:00 AM – 6:00 PM</span>
                    </div>
                    <div class="hero-guide-item">
                        <strong>Clinic Address</strong>
                        <span><?= e(CLINIC_ADDRESS) ?></span>
                    </div>
                    <div class="hero-guide-item">
                        <strong>Front Desk &amp; Help Line</strong>
                        <span><?= e(CLINIC_PHONE) ?> &middot; <?= e(CLINIC_EMAIL) ?></span>
                    </div>
                    <div class="hero-guide-item hero-guide-divider">
                        <strong>Online Scheduling &amp; Records</strong>
                        <span>Select your preferred specialist and open slot online—visit summaries and prescriptions stay available anytime.</span>
                    </div>
                </div>
            </div>
        </div>
    </div>
</section>

<section class="public-section" id="portals">
    <h2 class="section-heading">Clinic Access Portals</h2>
    <p class="section-sub">Select your portal to manage appointments, consultations, front-desk billing, or clinic operations.</p>
    <div class="grid-4-portals">
        <div class="portal-link-card">
            <div>
                <div class="portal-card-head">
                    <h3>Patient Portal</h3>
                    <span class="badge badge-info">Patients</span>
                </div>
                <p>Register online, pick your own credentials, book specialist slots, and view visit notes &amp; prescriptions.</p>
            </div>
            <div class="action-group" style="margin-top:14px;">
                <a href="<?= e(url('patient/login.php')) ?>" class="btn btn-primary btn-sm">Patient Sign In</a>
                <a href="<?= e(url('patient/register.php')) ?>" class="btn btn-secondary btn-sm">Register</a>
            </div>
        </div>

        <div class="portal-link-card">
            <div>
                <div class="portal-card-head">
                    <h3>Doctor Portal</h3>
                    <span class="badge badge-success">Physicians</span>
                </div>
                <p>Review daily patient queues, manage weekly consultation availability, record vitals, and issue e-prescriptions.</p>
            </div>
            <div class="action-group" style="margin-top:14px;">
                <a href="<?= e(url('doctor/login.php')) ?>" class="btn btn-primary btn-sm">Doctor Sign In</a>
            </div>
        </div>

        <div class="portal-link-card">
            <div>
                <div class="portal-card-head">
                    <h3>Receptionist Portal</h3>
                    <span class="badge badge-warning">Front Desk</span>
                </div>
                <p>Register walk-in patients, confirm appointments, generate itemized invoices, and issue official receipts.</p>
            </div>
            <div class="action-group" style="margin-top:14px;">
                <a href="<?= e(url('receptionist/login.php')) ?>" class="btn btn-primary btn-sm">Reception Sign In</a>
            </div>
        </div>

        <div class="portal-link-card">
            <div>
                <div class="portal-card-head">
                    <h3>Admin Portal</h3>
                    <span class="badge badge-neutral">Management</span>
                </div>
                <p>Manage doctors, clinic staff, departments, appointments, billing ledgers, and revenue reports.</p>
            </div>
            <div class="action-group" style="margin-top:14px;">
                <a href="<?= e(url('admin/login.php')) ?>" class="btn btn-primary btn-sm">Admin Sign In</a>
            </div>
        </div>
    </div>
</section>

<section class="public-section" id="departments" style="padding-top:8px;">
    <h2 class="section-heading">Clinical Departments &amp; Consultation Fees</h2>
    <p class="section-sub">Outpatient departments staffed by board-certified physicians.</p>
    <div class="grid-3">
        <?php foreach ($departments as $dept): ?>
            <div class="card dept-card" style="margin-bottom:0;">
                <div class="card-body">
                    <div class="dept-card-head">
                        <h3><?= e($dept['name']) ?></h3>
                        <span class="mono dept-code"><?= e($dept['code']) ?></span>
                    </div>
                    <p class="dept-desc"><?= e($dept['description']) ?></p>
                    <div class="dept-fee tabular-nums">
                        Standard Consultation: <?= e(format_currency($dept['consultation_fee'])) ?>
                    </div>
                </div>
            </div>
        <?php endforeach; ?>
    </div>
</section>

<section class="public-section" id="doctors" style="padding-top:12px;">
    <h2 class="section-heading">Our Medical Specialists</h2>
    <p class="section-sub">View specialist credentials and book an open time slot online.</p>
    <div class="grid-2">
        <?php foreach ($doctors as $doc): ?>
            <div class="card" style="margin-bottom:0;">
                <div class="card-body">
                    <div class="doc-card-head">
                        <div>
                            <h3 class="doc-card-name"><?= e($doc['full_name']) ?></h3>
                            <p class="doc-card-spec"><?= e($doc['department_name']) ?> &middot; <?= e($doc['specialization']) ?></p>
                        </div>
                        <span class="badge badge-success">Available</span>
                    </div>
                    <p class="doc-card-meta"><?= e($doc['qualification']) ?> &middot; <?= (int)$doc['experience_years'] ?> yrs experience &middot; <?= e($doc['room_number'] ?: 'Main Wing') ?></p>
                    <div class="doc-card-foot">
                        <span class="doc-card-fee tabular-nums">Fee: <?= e(format_currency($doc['consultation_fee'])) ?></span>
                        <a href="<?= e(url($currentUser && $currentUser['role'] === 'patient' ? 'patient/book_appointment.php?doctor_id=' . (int)$doc['id'] : 'patient/login.php')) ?>" class="btn btn-sm btn-secondary">Schedule Visit</a>
                    </div>
                </div>
            </div>
        <?php endforeach; ?>
    </div>
</section>

<footer class="app-footer public-footer">
    <span>&copy; <?= date('Y') ?> <?= e(APP_NAME) ?> &middot; <?= e(CLINIC_ADDRESS) ?></span>
    <span><?= e(CLINIC_PHONE) ?> &middot; <?= e(CLINIC_EMAIL) ?></span>
</footer>

<script src="<?= e(url('assets/js/script.js')) ?>"></script>
</body>
</html>
