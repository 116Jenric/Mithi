<?php
declare(strict_types=1);

session_start();

$allowedRoles = ['admin', 'super_admin'];

if (!empty($_SESSION['user_id']) && in_array(strtolower((string)($_SESSION['user_role'] ?? '')), $allowedRoles, true)) {
    header('Location: admin_dashboard.php');
    exit;
}

$error = '';
$emailInput = '';

function getTableCols(PDO $pdo, string $table): array
{
    try {
        $stmt = $pdo->query("SHOW COLUMNS FROM `{$table}`");
        $rows = $stmt ? $stmt->fetchAll() : [];
        return array_map(static fn(array $r): string => (string)$r['Field'], $rows);
    } catch (Throwable $e) {
        return [];
    }
}

function getClientIp(): string
{
    $ip = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
    if (strpos($ip, ',') !== false) {
        $ip = trim(explode(',', $ip)[0]);
    }
    return substr($ip !== '' ? $ip : '127.0.0.1', 0, 64);
}

function recordLoginLog(
    PDO $pdo,
    ?int $userId,
    string $loginValue,
    string $status,
    ?string $role = null,
    ?string $reason = null
): void {
    try {
        $cols = getTableCols($pdo, 'login_logs');
        if ($cols === []) {
            return;
        }

        $insertCols = [];
        $placeholders = [];
        $params = [];

        if (in_array('user_id', $cols, true)) {
            $insertCols[] = 'user_id';
            $placeholders[] = ':user_id';
            $params['user_id'] = $userId;
        }
        if (in_array('email', $cols, true)) {
            $insertCols[] = 'email';
            $placeholders[] = ':email';
            $params['email'] = substr($loginValue, 0, 190);
        } elseif (in_array('username', $cols, true)) {
            $insertCols[] = 'username';
            $placeholders[] = ':username';
            $params['username'] = substr($loginValue, 0, 190);
        }
        if (in_array('role', $cols, true)) {
            $insertCols[] = 'role';
            $placeholders[] = ':role';
            $params['role'] = $role !== null && $role !== '' ? substr($role, 0, 32) : null;
        }
        if (in_array('status', $cols, true)) {
            $insertCols[] = 'status';
            $placeholders[] = ':status';
            $params['status'] = substr($status, 0, 32);
        }
        if (in_array('reason', $cols, true)) {
            $insertCols[] = 'reason';
            $placeholders[] = ':reason';
            $params['reason'] = $reason !== null && $reason !== '' ? substr($reason, 0, 120) : null;
        }
        if (in_array('ip_address', $cols, true)) {
            $insertCols[] = 'ip_address';
            $placeholders[] = ':ip_address';
            $params['ip_address'] = getClientIp();
        }
        if (in_array('user_agent', $cols, true)) {
            $insertCols[] = 'user_agent';
            $placeholders[] = ':user_agent';
            $params['user_agent'] = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
        }

        if ($insertCols !== []) {
            $sql = 'INSERT INTO `login_logs` (' . implode(', ', $insertCols) . ') VALUES (' . implode(', ', $placeholders) . ')';
            $logStmt = $pdo->prepare($sql);
            $logStmt->execute($params);
        }
    } catch (Throwable $ignored) {
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $emailInput = trim((string)($_POST['email'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($emailInput === '' || $password === '') {
        $error = 'Please enter both your email address and password.';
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

            $userCols = getTableCols($pdo, 'users');
            $loginCol = in_array('email', $userCols, true)
                ? 'email'
                : (in_array('username', $userCols, true) ? 'username' : 'email');

            $passCol = in_array('password_hash', $userCols, true)
                ? 'password_hash'
                : (in_array('password', $userCols, true) ? 'password' : 'password_hash');

            $selectCols = ['id', "`{$loginCol}` AS login_val", "`{$passCol}` AS pass_val", 'role'];
            if (in_array('is_active', $userCols, true)) {
                $selectCols[] = 'is_active';
            }
            if (in_array('status', $userCols, true)) {
                $selectCols[] = 'status';
            }

            $sql = 'SELECT ' . implode(', ', $selectCols) . " FROM users WHERE TRIM(LOWER(`{$loginCol}`)) = TRIM(LOWER(:login_val)) LIMIT 1";
            $stmt = $pdo->prepare($sql);
            $stmt->execute(['login_val' => $emailInput]);
            $user = $stmt->fetch();

            $role = strtolower(trim((string)($user['role'] ?? '')));
            $hashVal = trim((string)($user['pass_val'] ?? ''));
            $loginDisplay = (string)($user['login_val'] ?? $emailInput);

            $passwordValid = false;
            if ($user && $hashVal !== '') {
                $passwordValid = password_verify($password, $hashVal) || hash_equals($hashVal, $password);
            }

            if (!$user) {
                $error = 'Invalid email or password.';
                recordLoginLog($pdo, null, $emailInput, 'failed', null, 'Account not found');
            } elseif (!$passwordValid) {
                $error = 'Invalid email or password.';
                recordLoginLog($pdo, (int)$user['id'], $loginDisplay, 'failed', $role !== '' ? $role : null, 'Invalid password');
            } elseif (!in_array($role, $allowedRoles, true)) {
                $error = 'Invalid email or password.';
                recordLoginLog($pdo, (int)$user['id'], $loginDisplay, 'failed', $role !== '' ? $role : null, 'Role not allowed');
            } else {
                $isActive = false;
                if (array_key_exists('is_active', $user)) {
                    $isActive = (int)($user['is_active'] ?? 0) === 1;
                } elseif (array_key_exists('status', $user)) {
                    $isActive = strtolower(trim((string)($user['status'] ?? ''))) === 'active';
                } else {
                    $isActive = true;
                }

                if (!$isActive) {
                    $error = 'Your account is pending approval or inactive in the Notification Tab by an active administrator.';
                    recordLoginLog($pdo, (int)$user['id'], $loginDisplay, 'pending', $role, 'Account pending or inactive');
                } else {
                    session_regenerate_id(true);
                    $_SESSION['user_id'] = (int)$user['id'];
                    $_SESSION['user_email'] = $loginDisplay;
                    $_SESSION['user_name'] = $loginDisplay;
                    $_SESSION['user_role'] = $role;

                    recordLoginLog($pdo, (int)$user['id'], $loginDisplay, 'success', $role, 'Authenticated');

                    header('Location: admin_dashboard.php');
                    exit;
                }
            }
        } catch (Throwable $e) {
            $error = 'Database connection error: ' . htmlspecialchars($e->getMessage());
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Mithi | Admin &amp; Super Admin Sign In</title>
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

        .login-card {
            width: 100%;
            max-width: 420px;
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

        .brand-sub { font-size: 12px; color: var(--brand-1); font-weight: 600; }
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

        .form-group { margin-bottom: 14px; }
        label { display: block; font-size: 12px; font-weight: 600; color: var(--dark-2); margin-bottom: 6px; }

        input {
            width: 100%;
            padding: 10px 12px;
            border-radius: 9px;
            border: 1px solid var(--border-strong);
            background-color: var(--light-3);
            color: var(--dark-1);
            font-family: 'Inter', sans-serif;
            font-size: 13px;
        }

        input:focus {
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
    <div class="login-card">
        <div class="brand-row">
            <img class="logo-circle" src="mithi_circle_logo.png" alt="Mithi circular M logo">
            <div>
                <div class="brand-title">Mithi</div>
                <div class="brand-sub">Module 12 • Admin &amp; Super Admin Portal</div>
            </div>
        </div>

        <h1>Sign In</h1>
        <p class="desc">Exclusive access for approved Admins and Super Admins.</p>

        <?php if ($error !== ''): ?>
            <div class="alert-error"><?= $error ?></div>
        <?php endif; ?>

        <form method="POST" action="login.php">
            <div class="form-group">
                <label for="email">Email Address</label>
                <input type="email" id="email" name="email" value="<?= htmlspecialchars($emailInput) ?>" required autocomplete="email">
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required autocomplete="current-password">
            </div>

            <button type="submit" class="btn-submit">Sign In</button>
        </form>

        <div class="footer-row">
            <span>Need access? <a href="signup.php">Sign-Up</a></span>
            <button type="button" class="theme-link" id="loginThemeBtn" onclick="toggleLoginTheme()">Dark Mode</button>
        </div>
    </div>

    <script>
        function applyLoginTheme(isDark) {
            document.body.classList.toggle('dark-mode', isDark);
            const btn = document.getElementById('loginThemeBtn');
            if (btn) btn.textContent = isDark ? 'Light Mode' : 'Dark Mode';
        }
        function toggleLoginTheme() {
            const next = !document.body.classList.contains('dark-mode');
            localStorage.setItem('mithi_dark_mode', next ? '1' : '0');
            applyLoginTheme(next);
        }
        const savedTheme = localStorage.getItem('mithi_dark_mode');
        applyLoginTheme(savedTheme === null ? true : savedTheme === '1');
    </script>
</body>
</html>