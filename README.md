# Healthcare Appointment and Clinic Operations System

Offline-ready clinic management project using PHP 8+, MySQL/MariaDB, HTML, local CSS and vanilla JavaScript. Intended for XAMPP localhost.

## Run with XAMPP
1. Extract `Healthcare-Appointment-Clinic-System` into `C:\xampp\htdocs\`.
2. Start **Apache** and **MySQL** from XAMPP Control Panel.
3. Open phpMyAdmin (`http://localhost/phpmyadmin`) and import `database/database.sql` into a database named `healthcare_system`. The SQL file creates the database and tables and adds demo records, including all 20 requested departments plus Cardiology. **It drops/recreates project tables during import; do not import into a database containing important data.**
   - If you already have this project database and want to keep its patients, doctors, and appointments, select `healthcare_system` in phpMyAdmin and import `database/add_departments_migration.sql` instead. This migration is repeatable and activates/adds the requested departments without dropping existing data.
4. Default XAMPP DB settings are in `config/database.php` (`127.0.0.1`, port `3306`, database `healthcare_system`, user `root`, blank password). Change them if your local MySQL setup differs.
5. Visit `http://localhost/Healthcare-Appointment-Clinic-System/` and choose Login.

## Demo accounts
- Admin: `admin@cliniccare.local` / `Admin@123`
- Doctor: `dr.sarah@cliniccare.local` / `Doctor@123`
- Receptionist: `reception@cliniccare.local` / `Reception@123`
- Patient: `patient@cliniccare.local` / `Patient@123`

Demo credentials are for local evaluation only. Change passwords before using any real patient information.

## Roles
Admin manages clinic users, doctors, patients, departments, appointments and billing. Doctors review their appointments and manage visit records/prescriptions. Receptionists register patients and handle appointments/billing. Patients manage their profile and appointments.

## Offline notes
The app uses local project assets and does not require external APIs/CDNs for its core operation. XAMPP and the browser are local software; no internet connection is required after installation.

## Troubleshooting
- Ensure Apache and MySQL are running.
- Confirm database name, port, username and password in `config/database.php`.
- If tables are missing, import `database/database.sql` into `healthcare_system`.
- Use PHP 8+ and enable PDO MySQL in the XAMPP PHP configuration.

## Department management
- Admin: open **Manage Departments** to search, add, edit, activate/deactivate, and review doctor and appointment counts for each department.
- The department directory is shared by doctor management and patient appointment booking. Assign each doctor to the correct department before accepting bookings.
- The database includes: Neurology, Orthopedics, Dermatology, Pediatrics, Gynecology, Oncology, Radiology, Dentistry, Ophthalmology, Psychiatry, ENT, Urology, Gastroenterology, Emergency Medicine, General Medicine, General Surgery, Pulmonology, Nephrology, Endocrinology, and Physiotherapy. Cardiology is retained as an additional department for the existing demo doctor.
