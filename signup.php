<?php
declare(strict_types=1);

session_start();

$allowedRoles = ['admin', 'super_admin'];

if (!empty($_SESSION['user_id']) && in_array(strtolower((string)($_SESSION['user_role'] ?? '')), $allowedRoles, true)) {
    header('Location: admin_dashboard.php');
    exit;
}

$error = '';
$success = '';
$nameInput = '';
$emailInput = '';
$roleInput = 'admin';

function getTableColumns(PDO $pdo, string $tableName): array
{
    $stmt = $pdo->query("SHOW COLUMNS FROM `{$tableName}`");
    $rows = $stmt ? $stmt->fetchAll() : [];
    return array_map(static fn(array $r): string => (string)$r['Field'], $rows);
}

function seedPrivilegedAccess(PDO $pdo, int $userId, string $role): void
{
    $permissions = ($role === 'super_admin')
        ? ['USER_MANAGE', 'ACCOUNT_STATUS', 'RBAC_MANAGE', 'LOGIN_MONITOR', 'AUDIT_VIEW', 'SYSTEM_CONFIG', 'ANNOUNCEMENT_MANAGE', 'BACKUP_MONITOR']
        : ['USER_MANAGE', 'ACCOUNT_STATUS', 'LOGIN_MONITOR', 'AUDIT_VIEW', 'ANNOUNCEMENT_MANAGE', 'BACKUP_MONITOR'];

    $modules = ($role === 'super_admin')
        ? ['ADMIN_USERS', 'ADMIN_RBAC', 'ADMIN_SECURITY', 'ADMIN_AUDIT', 'ADMIN_CONFIG', 'ADMIN_ANNOUNCEMENTS', 'ADMIN_BACKUPS', 'MARKETPLACE_CORE']
        : ['ADMIN_USERS', 'ADMIN_SECURITY', 'ADMIN_AUDIT', 'ADMIN_ANNOUNCEMENTS', 'ADMIN_BACKUPS', 'MARKETPLACE_CORE'];

    $permCols = getTableColumns($pdo, 'user_permissions');
    if (in_array('permission_code', $permCols, true)) {
        $hasUserId = in_array('user_id', $permCols, true);
        $sql = $hasUserId
            ? 'INSERT IGNORE INTO user_permissions (user_id, permission_code) VALUES (:user_id, :code)'
            : 'INSERT IGNORE INTO user_permissions (permission_code) VALUES (:code)';
        $permStmt = $pdo->prepare($sql);

        foreach ($permissions as $code) {
            $params = ['code' => $code];
            if ($hasUserId) {
                $params['user_id'] = $userId;
            }
            $permStmt->execute($params);
        }
    }

    $modCols = getTableColumns($pdo, 'user_module_access');
    if (in_array('module_code', $modCols, true)) {
        $hasUserId = in_array('user_id', $modCols, true);
        $hasIsEnabled = in_array('is_enabled', $modCols, true);

        $cols = ['module_code'];
        $placeholders = [':code'];
        if ($hasUserId) {
            $cols[] = 'user_id';
            $placeholders[] = ':user_id';
        }
        if ($hasIsEnabled) {
            $cols[] = 'is_enabled';
            $placeholders[] = ':is_enabled';
        }

        $sql = 'INSERT IGNORE INTO user_module_access (' . implode(', ', $cols) . ') VALUES (' . implode(', ', $placeholders) . ')';
        $modStmt = $pdo->prepare($sql);

        foreach ($modules as $code) {
            $params = ['code' => $code];
            if ($hasUserId) {
                $params['user_id'] = $userId;
            }
            if ($hasIsEnabled) {
                $params['is_enabled'] = 1;
            }
            $modStmt->execute($params);
        }
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $nameInput = trim((string)($_POST['name'] ?? ''));
    $emailInput = trim((string)($_POST['email'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $confirmPassword = (string)($_POST['confirm_password'] ?? '');
    $requestedRole = strtolower(trim((string)($_POST['role'] ?? 'admin')));
    $roleInput = in_array($requestedRole, $allowedRoles, true) ? $requestedRole : 'admin';

    if ($nameInput === '' || $emailInput === '' || $password === '' || $confirmPassword === '') {
        $error = 'Please fill in all required fields.';
    } elseif (!filter_var($emailInput, FILTER_VALIDATE_EMAIL)) {
        $error = 'Please enter a valid email address.';
    } elseif (strlen($password) < 6) {
        $error = 'Password must be at least 6 characters long.';
    } elseif (!hash_equals($password, $confirmPassword)) {
        $error = 'Passwords do not match.';
    } else {
        try {
            $pdo = new PDO(
                'mysql:host=gateway01.ap-southeast-1.prod.aws.tidbcloud.com;port=4000;dbname=mithi_v2;charset=utf8mb4',
                '323ib8gqNPJCmo6.root',
                '3uhraqrsazLC4izh',
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_PERSISTENT => false,
                    PDO::ATTR_TIMEOUT => 15,
                    PDO::MYSQL_ATTR_SSL_CA => __DIR__ . '/isrgrootx1.pem',
                    PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
                ]
            );

            $userCols = getTableColumns($pdo, 'users');
            $lookupCol = in_array('email', $userCols, true) ? 'email' : 'username';
            $passCol = in_array('password_hash', $userCols, true) ? 'password_hash' : 'password';

            $checkStmt = $pdo->prepare("SELECT id FROM users WHERE {$lookupCol} = :login_val LIMIT 1");
            $checkStmt->execute(['login_val' => $emailInput]);

            if ($checkStmt->fetch()) {
                $error = 'An account with that email address already exists.';
            } else {
                $pdo->beginTransaction();

                $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

                $insertCols = [$lookupCol, $passCol, 'role'];
                $placeholders = [':login_val', ':pass_val', ':role'];
                $params = [
                    'login_val' => $emailInput,
                    'pass_val' => $hashedPassword,
                    'role' => $roleInput,
                ];

                if (in_array('name', $userCols, true)) {
                    $insertCols[] = 'name';
                    $placeholders[] = ':name';
                    $params['name'] = $nameInput;
                }

                if (in_array('status', $userCols, true)) {
                    $insertCols[] = 'status';
                    $placeholders[] = ':status';
                    $params['status'] = 'pending';
                } elseif (in_array('is_active', $userCols, true)) {
                    $insertCols[] = 'is_active';
                    $placeholders[] = ':is_active';
                    $params['is_active'] = 1;
                }

                $sql = 'INSERT INTO users (' . implode(', ', $insertCols) . ') VALUES (' . implode(', ', $placeholders) . ')';
                $insertStmt = $pdo->prepare($sql);
                $insertStmt->execute($params);

                $newUserId = (int)$pdo->lastInsertId();
                seedPrivilegedAccess($pdo, $newUserId, $roleInput);

                $pdo->commit();

                $success = 'Approval request sent! Your ' . strtoupper($roleInput) . ' account is pending approval in the Notification Tab by admin@mithi.com.';
                $nameInput = '';
                $emailInput = '';
                $roleInput = 'admin';
            }
        } catch (Throwable $e) {
            if (isset($pdo) && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            $error = 'Database error: ' . htmlspecialchars($e->getMessage());
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Mithi | Admin &amp; Super Admin Registration</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Montserrat+Alternates:wght@700;800&family=Montserrat:wght@600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --dark-1: #3B4F66;
            --dark-2: #4B5563;
            --dark-3: #6B7280;
            --brand-1: #9E6F21;
            --brand-2: #D98C1F;
            --light-1: #FFFFFF;
            --light-2: #F4EFE3;
            --light-3: #FAF8F3;
            --border: #E5DEC9;
            --border-strong: #D5CBB3;
            --success-bg: #EAF6EE;
            --success-text: #1E6B3B;
            --danger-bg: #FDECEC;
            --danger-text: #A62626;
        }

        body.dark-mode {
            --dark-1: #F3F4F6;
            --dark-2: #D1D5DB;
            --dark-3: #9CA3AF;
            --brand-1: #F59E0B;
            --brand-2: #D98C1F;
            --light-1: #16202C;
            --light-2: #1E2B3B;
            --light-3: #0F1722;
            --border: #2B3A4E;
            --border-strong: #3B4F66;
            --success-bg: #143624;
            --success-text: #6EE7A0;
            --danger-bg: #3B161A;
            --danger-text: #FCA5A5;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            min-height: 100vh;
            background-color: var(--light-3);
            color: var(--dark-1);
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 24px;
        }

        .signup-card {
            width: 100%;
            max-width: 440px;
            background-color: var(--light-1);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 28px;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.08);
        }

        .brand-row {
            display: flex;
            align-items: center;
            gap: 12px;
            background-color: var(--light-2);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 12px 14px;
            margin-bottom: 20px;
        }

        .logo-circle {
            width: 48px;
            height: 48px;
            border-radius: 50%;
            object-fit: cover;
            flex-shrink: 0;
        }

        .brand-title {
            font-family: 'Montserrat Alternates', 'Montserrat', sans-serif;
            font-weight: 800;
            font-size: 19px;
            color: var(--dark-1);
        }

        .brand-sub {
            font-size: 12px;
            color: var(--brand-1);
            font-weight: 600;
        }

        h1 { font-family: 'Montserrat', 'Inter', sans-serif; font-size: 20px; margin-bottom: 6px; }
        .desc { font-size: 13px; color: var(--dark-3); margin-bottom: 18px; }

        .alert-error {
            background-color: var(--danger-bg);
            color: var(--danger-text);
            border-radius: 10px;
            padding: 10px 12px;
            font-size: 13px;
            margin-bottom: 16px;
        }

        .alert-success {
            background-color: var(--success-bg);
            color: var(--success-text);
            border-radius: 10px;
            padding: 10px 12px;
            font-size: 13px;
            margin-bottom: 16px;
        }

        .form-group { margin-bottom: 14px; }
        label { display: block; font-size: 12px; font-weight: 600; color: var(--dark-2); margin-bottom: 6px; }

        input, select {
            width: 100%;
            padding: 10px 12px;
            border-radius: 9px;
            border: 1px solid var(--border-strong);
            background-color: var(--light-3);
            color: var(--dark-1);
            font-family: 'Inter', sans-serif;
            font-size: 13px;
        }

        input:focus, select:focus {
            outline: none;
            border-color: var(--brand-2);
            background-color: var(--light-1);
        }

        .btn-submit {
            width: 100%;
            padding: 10px 16px;
            border-radius: 9px;
            border: none;
            background-color: var(--brand-2);
            color: #FFFFFF;
            font-family: 'Inter', sans-serif;
            font-weight: 600;
            font-size: 14px;
            cursor: pointer;
            margin-top: 6px;
        }

        .btn-submit:hover { background-color: var(--brand-1); }

        .footer-row {
            margin-top: 16px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 10px;
            font-size: 12px;
            color: var(--dark-3);
        }

        .footer-row a { color: var(--brand-1); font-weight: 600; text-decoration: none; }
        .footer-row a:hover { text-decoration: underline; }

        .theme-link {
            background: none;
            border: 1px solid var(--border-strong);
            color: var(--dark-1);
            border-radius: 8px;
            padding: 5px 10px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
        }
    </style>
</head>
<body>
    <div class="signup-card">
        <div class="brand-row">
            <img class="logo-circle" src="mithi_circle_logo.png" alt="Mithi circular M logo">
            <div>
                <div class="brand-title">Mithi</div>
                <div class="brand-sub">Module 12 • Admin Approval Request</div>
            </div>
        </div>

        <h1>Request Privileged Account</h1>
        <p class="desc">New Admin and Super Admin accounts require approval from an active administrator.</p>

        <?php if ($error !== ''): ?>
            <div class="alert-error"><?= $error ?></div>
        <?php endif; ?>

        <?php if ($success !== ''): ?>
            <div class="alert-success"><?= htmlspecialchars($success) ?></div>
        <?php endif; ?>

        <form method="POST" action="signup.php">
            <div class="form-group">
                <label for="name">Full Name</label>
                <input type="text" id="name" name="name" value="<?= htmlspecialchars($nameInput) ?>" required autocomplete="name">
            </div>

            <div class="form-group">
                <label for="email">Email Address</label>
                <input type="email" id="email" name="email" value="<?= htmlspecialchars($emailInput) ?>" required autocomplete="email">
            </div>

            <div class="form-group">
                <label for="role">Requested Role</label>
                <select id="role" name="role">
                    <option value="admin" <?= $roleInput === 'admin' ? 'selected' : '' ?>>Admin</option>
                    <option value="super_admin" <?= $roleInput === 'super_admin' ? 'selected' : '' ?>>Super Admin</option>
                </select>
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required autocomplete="new-password">
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm Password</label>
                <input type="password" id="confirm_password" name="confirm_password" required autocomplete="new-password">
            </div>

            <button type="submit" class="btn-submit">Submit Approval Request</button>
        </form>

        <div class="footer-row">
            <span>Already approved? <a href="login.php">Sign In</a></span>
            <button type="button" class="theme-link" id="signupThemeBtn" onclick="toggleSignupTheme()">Dark Mode</button>
        </div>
    </div>

    <script>
        function applySignupTheme(isDark) {
            document.body.classList.toggle('dark-mode', isDark);
            const btn = document.getElementById('signupThemeBtn');
            if (btn) btn.textContent = isDark ? 'Light Mode' : 'Dark Mode';
        }
        function toggleSignupTheme() {
            const next = !document.body.classList.contains('dark-mode');
            localStorage.setItem('mithi_dark_mode', next ? '1' : '0');
            applySignupTheme(next);
        }
        applySignupTheme(localStorage.getItem('mithi_dark_mode') === '1');
    </script>
</body>
</html>