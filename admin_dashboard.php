<?php
declare(strict_types=1);

session_start();

$allowedRoles = ['admin', 'super_admin'];
$currentUserId = (int)($_SESSION['user_id'] ?? 0);
$currentUserEmail = trim((string)($_SESSION['user_email'] ?? ''));
$currentUserName = trim((string)($_SESSION['user_name'] ?? $currentUserEmail));
$currentUserRole = strtolower(trim((string)($_SESSION['user_role'] ?? '')));

if ($currentUserId <= 0 || !in_array($currentUserRole, $allowedRoles, true)) {
    header('Location: login.php');
    exit;
}

$isSuperAdmin = $currentUserRole === 'super_admin';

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

function tableExists(PDO $pdo, string $table): bool
{
    return getTableCols($pdo, $table) !== [];
}

function getClientIp(): string
{
    $ip = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
    if (strpos($ip, ',') !== false) {
        $ip = trim(explode(',', $ip)[0]);
    }
    return substr($ip !== '' ? $ip : '127.0.0.1', 0, 64);
}

function recordAuditLog(
    PDO $pdo,
    int $actorId,
    string $actorEmail,
    string $actorRole,
    string $action,
    string $targetTable,
    string $targetId = '',
    string $details = ''
): void {
    try {
        $cols = getTableCols($pdo, 'audit_logs');
        if ($cols === []) {
            return;
        }

        $insertCols = [];
        $placeholders = [];
        $params = [];

        if (in_array('actor_user_id', $cols, true)) {
            $insertCols[] = 'actor_user_id';
            $placeholders[] = ':actor_user_id';
            $params['actor_user_id'] = $actorId;
        }
        if (in_array('actor_email', $cols, true)) {
            $insertCols[] = 'actor_email';
            $placeholders[] = ':actor_email';
            $params['actor_email'] = substr($actorEmail, 0, 190);
        }
        if (in_array('actor_role', $cols, true)) {
            $insertCols[] = 'actor_role';
            $placeholders[] = ':actor_role';
            $params['actor_role'] = substr($actorRole, 0, 32);
        }
        if (in_array('action', $cols, true)) {
            $insertCols[] = 'action';
            $placeholders[] = ':action';
            $params['action'] = substr($action, 0, 80);
        }
        if (in_array('target_table', $cols, true)) {
            $insertCols[] = 'target_table';
            $placeholders[] = ':target_table';
            $params['target_table'] = substr($targetTable, 0, 80);
        }
        if (in_array('target_id', $cols, true)) {
            $insertCols[] = 'target_id';
            $placeholders[] = ':target_id';
            $params['target_id'] = $targetId !== '' ? substr($targetId, 0, 64) : null;
        }
        if (in_array('details', $cols, true)) {
            $insertCols[] = 'details';
            $placeholders[] = ':details';
            $params['details'] = $details !== '' ? substr($details, 0, 255) : null;
        }
        if (in_array('ip_address', $cols, true)) {
            $insertCols[] = 'ip_address';
            $placeholders[] = ':ip_address';
            $params['ip_address'] = getClientIp();
        }

        if ($insertCols !== []) {
            $sql = 'INSERT INTO `audit_logs` (' . implode(', ', $insertCols) . ') VALUES (' . implode(', ', $placeholders) . ')';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
        }
    } catch (Throwable $ignored) {
    }
}

$dbError = '';
$flashSuccess = '';
$flashError = '';
$pdo = null;

try {
    $dbHost = getenv('DB_HOST') ?: 'gateway01.ap-southeast-1.prod.aws.tidbcloud.com';
    $dbPort = getenv('DB_PORT') ?: '4000';
    $dbName = getenv('DB_NAME') ?: 'mithi_v2';
    $dbUser = getenv('DB_USER') ?: '323ib8gqNPJCmo6.root';
    $dbPass = getenv('DB_PASSWORD') ?: '3uhraqrsazLC4izh';

    $caPath = __DIR__ . '/isrgrootx1.pem';
    $pdoOptions = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_PERSISTENT => false,
        PDO::ATTR_TIMEOUT => 15,
    ];
    if (is_file($caPath)) {
        $pdoOptions[PDO::MYSQL_ATTR_SSL_CA] = $caPath;
        $pdoOptions[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = true;
    }

    $pdo = new PDO(
        "mysql:host={$dbHost};port={$dbPort};dbname={$dbName};charset=utf8mb4",
        $dbUser,
        $dbPass,
        $pdoOptions
    );
} catch (Throwable $e) {
    $dbError = $e->getMessage();
}

$tab = strtolower(trim((string)($_GET['tab'] ?? 'dashboard')));
$validTabs = ['dashboard', 'users', 'notifications', 'audit', 'settings', 'backups'];
if ($isSuperAdmin) {
    $validTabs[] = 'rbac';
}
if (!in_array($tab, $validTabs, true)) {
    $tab = 'dashboard';
}

if ($pdo instanceof PDO) {
    try {
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS `login_logs` (
                `id` BIGINT AUTO_INCREMENT PRIMARY KEY,
                `user_id` BIGINT NULL,
                `email` VARCHAR(190) NULL,
                `role` VARCHAR(32) NULL,
                `status` VARCHAR(32) NOT NULL,
                `reason` VARCHAR(120) NULL,
                `ip_address` VARCHAR(64) NULL,
                `user_agent` VARCHAR(255) NULL,
                `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS `audit_logs` (
                `id` BIGINT AUTO_INCREMENT PRIMARY KEY,
                `actor_user_id` BIGINT NULL,
                `actor_email` VARCHAR(190) NULL,
                `actor_role` VARCHAR(32) NULL,
                `action` VARCHAR(80) NOT NULL,
                `target_table` VARCHAR(80) NOT NULL,
                `target_id` VARCHAR(64) NULL,
                `details` VARCHAR(255) NULL,
                `ip_address` VARCHAR(64) NULL,
                `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS `portal_announcements` (
                `id` BIGINT AUTO_INCREMENT PRIMARY KEY,
                `title` VARCHAR(160) NOT NULL,
                `body` TEXT NOT NULL,
                `is_active` TINYINT(1) NOT NULL DEFAULT 1,
                `author_id` BIGINT NULL,
                `author_label` VARCHAR(160) NULL,
                `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS `rbac_modules` (
                `id` INT AUTO_INCREMENT PRIMARY KEY,
                `module_key` VARCHAR(64) NOT NULL UNIQUE,
                `module_name` VARCHAR(120) NOT NULL,
                `allowed_roles` VARCHAR(120) NOT NULL DEFAULT 'admin,super_admin',
                `is_enabled` TINYINT(1) NOT NULL DEFAULT 1,
                `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
            )
        ");

        $seedModules = [
            ['user_management', 'Centralized User & Role Control', 'admin,super_admin'],
            ['audit_trail', 'Login & Security Audit Trail', 'admin,super_admin'],
            ['rbac_governance', 'RBAC Permissions & Module Locks', 'super_admin'],
        ];
        $seedStmt = $pdo->prepare("
            INSERT IGNORE INTO `rbac_modules` (`module_key`, `module_name`, `allowed_roles`, `is_enabled`)
            VALUES (:k, :n, :r, 1)
        ");
        foreach ($seedModules as $m) {
            $seedStmt->execute(['k' => $m[0], 'n' => $m[1], 'r' => $m[2]]);
        }
    } catch (Throwable $ignored) {
    }
}

if ($pdo instanceof PDO && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $postAction = trim((string)($_POST['action'] ?? ''));
    $returnTab = trim((string)($_POST['return_tab'] ?? $tab));
    if (in_array($returnTab, $validTabs, true)) {
        $tab = $returnTab;
    }

    try {
        if ($postAction === 'approve_user' || $postAction === 'reject_user' || $postAction === 'toggle_user_active') {
            $targetUserId = (int)($_POST['target_user_id'] ?? 0);
            if ($targetUserId <= 0) {
                $flashError = 'Invalid target user ID.';
            } else {
                $uCols = getTableCols($pdo, 'users');
                $tStmt = $pdo->prepare('SELECT * FROM `users` WHERE `id` = :id LIMIT 1');
                $tStmt->execute(['id' => $targetUserId]);
                $targetUser = $tStmt->fetch();

                if (!$targetUser) {
                    $flashError = 'User account not found.';
                } else {
                    $targetRole = strtolower(trim((string)($targetUser['role'] ?? '')));
                    $targetEmail = (string)($targetUser['email'] ?? ('user #' . $targetUserId));

                    if ($targetRole === 'super_admin' && !$isSuperAdmin) {
                        $flashError = 'Only a Super Admin can modify another Super Admin account.';
                    } elseif ($targetUserId === $currentUserId && ($postAction === 'reject_user' || $postAction === 'toggle_user_active')) {
                        $flashError = 'You cannot deactivate or reject your own active administrator session.';
                    } else {
                        if ($postAction === 'approve_user') {
                            $sets = [];
                            if (in_array('is_active', $uCols, true)) {
                                $sets[] = '`is_active` = 1';
                            }
                            if (in_array('status', $uCols, true)) {
                                $sets[] = "`status` = 'active'";
                            }
                            if ($sets !== []) {
                                $up = $pdo->prepare('UPDATE `users` SET ' . implode(', ', $sets) . ' WHERE `id` = :id');
                                $up->execute(['id' => $targetUserId]);
                            }
                            recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'APPROVE_USER', 'users', (string)$targetUserId, "Approved {$targetEmail} ({$targetRole})");
                            $flashSuccess = "Approved account for {$targetEmail}.";
                        } elseif ($postAction === 'reject_user') {
                            $sets = [];
                            if (in_array('is_active', $uCols, true)) {
                                $sets[] = '`is_active` = 0';
                            }
                            if (in_array('status', $uCols, true)) {
                                $sets[] = "`status` = 'rejected'";
                            }
                            if ($sets !== []) {
                                $up = $pdo->prepare('UPDATE `users` SET ' . implode(', ', $sets) . ' WHERE `id` = :id');
                                $up->execute(['id' => $targetUserId]);
                            }
                            recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'REJECT_USER', 'users', (string)$targetUserId, "Rejected {$targetEmail} ({$targetRole})");
                            $flashSuccess = "Rejected account request for {$targetEmail}.";
                        } elseif ($postAction === 'toggle_user_active') {
                            $currentlyActive = false;
                            if (array_key_exists('is_active', $targetUser)) {
                                $currentlyActive = (int)($targetUser['is_active'] ?? 0) === 1;
                            } elseif (array_key_exists('status', $targetUser)) {
                                $currentlyActive = strtolower(trim((string)($targetUser['status'] ?? ''))) === 'active';
                            }
                            $nextActive = !$currentlyActive;
                            $sets = [];
                            if (in_array('is_active', $uCols, true)) {
                                $sets[] = '`is_active` = ' . ($nextActive ? '1' : '0');
                            }
                            if (in_array('status', $uCols, true)) {
                                $sets[] = "`status` = '" . ($nextActive ? 'active' : 'inactive') . "'";
                            }
                            if ($sets !== []) {
                                $up = $pdo->prepare('UPDATE `users` SET ' . implode(', ', $sets) . ' WHERE `id` = :id');
                                $up->execute(['id' => $targetUserId]);
                            }
                            $stateLabel = $nextActive ? 'Activated' : 'Deactivated';
                            recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'TOGGLE_USER_STATUS', 'users', (string)$targetUserId, "{$stateLabel} {$targetEmail}");
                            $flashSuccess = "{$stateLabel} account for {$targetEmail}.";
                        }
                    }
                }
            }
        } elseif ($postAction === 'update_user_role' && $isSuperAdmin) {
            $targetUserId = (int)($_POST['target_user_id'] ?? 0);
            $newRole = strtolower(trim((string)($_POST['new_role'] ?? '')));
            $allowedTargetRoles = ['customer', 'seller', 'admin', 'super_admin'];
            if ($targetUserId > 0 && in_array($newRole, $allowedTargetRoles, true)) {
                $up = $pdo->prepare('UPDATE `users` SET `role` = :role WHERE `id` = :id');
                $up->execute(['role' => $newRole, 'id' => $targetUserId]);
                recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'UPDATE_USER_ROLE', 'users', (string)$targetUserId, "Changed role to {$newRole}");
                $flashSuccess = "Updated user #{$targetUserId} role to " . strtoupper($newRole) . '.';
            } else {
                $flashError = 'Invalid role selection.';
            }
        } elseif ($postAction === 'create_announcement') {
            $title = trim((string)($_POST['announcement_title'] ?? ''));
            $body = trim((string)($_POST['announcement_body'] ?? ''));
            if ($title === '' || $body === '') {
                $flashError = 'Please enter both an announcement title and message.';
            } else {
                $ins = $pdo->prepare('INSERT INTO `portal_announcements` (`title`, `body`, `is_active`, `author_id`, `author_label`) VALUES (:t, :b, 1, :aid, :alabel)');
                $ins->execute([
                    't' => substr($title, 0, 160),
                    'b' => $body,
                    'aid' => $currentUserId,
                    'alabel' => substr($currentUserName, 0, 160),
                ]);
                $newId = (string)$pdo->lastInsertId();
                recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'CREATE_ANNOUNCEMENT', 'portal_announcements', $newId, "Published: {$title}");
                $flashSuccess = 'Announcement published.';
            }
        } elseif ($postAction === 'toggle_announcement') {
            $annId = (int)($_POST['announcement_id'] ?? 0);
            if ($annId > 0) {
                $up = $pdo->prepare('UPDATE `portal_announcements` SET `is_active` = IF(`is_active` = 1, 0, 1) WHERE `id` = :id');
                $up->execute(['id' => $annId]);
                recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'TOGGLE_ANNOUNCEMENT', 'portal_announcements', (string)$annId, 'Toggled announcement visibility');
                $flashSuccess = "Updated announcement #{$annId}.";
            }
        } elseif ($postAction === 'toggle_rbac_module' && $isSuperAdmin) {
            $modId = (int)($_POST['module_id'] ?? 0);
            if ($modId > 0) {
                $up = $pdo->prepare('UPDATE `rbac_modules` SET `is_enabled` = IF(`is_enabled` = 1, 0, 1) WHERE `id` = :id');
                $up->execute(['id' => $modId]);
                recordAuditLog($pdo, $currentUserId, $currentUserEmail, $currentUserRole, 'TOGGLE_RBAC_MODULE', 'rbac_modules', (string)$modId, 'Toggled module availability');
                $flashSuccess = "Updated RBAC module #{$modId}.";
            }
        }
    } catch (Throwable $e) {
        $flashError = 'Action failed: ' . $e->getMessage();
    }
}

$totalUsers = 0;
$activeUsersCount = 0;
$pendingUsersCount = 0;
$rbacTotalCount = 0;
$rbacEnabledCount = 0;
$tableCount = 0;
$estimatedRows = 0;

$allUsers = [];
$pendingUsers = [];
$announcements = [];
$rbacModules = [];
$dbTables = [];

if ($pdo instanceof PDO) {
    try {
        $uCols = getTableCols($pdo, 'users');
        if ($uCols !== []) {
            $uStmt = $pdo->query('SELECT * FROM `users` ORDER BY `id` DESC');
            $allUsers = $uStmt ? $uStmt->fetchAll() : [];
            $totalUsers = count($allUsers);

            foreach ($allUsers as $u) {
                $uRole = strtolower(trim((string)($u['role'] ?? '')));
                $uStatus = strtolower(trim((string)($u['status'] ?? '')));
                $hasIsActive = array_key_exists('is_active', $u);
                $isAct = $hasIsActive ? ((int)($u['is_active'] ?? 0) === 1) : ($uStatus === 'active');

                if ($isAct) {
                    $activeUsersCount++;
                } elseif (in_array($uRole, ['admin', 'super_admin'], true) && $uStatus !== 'rejected') {
                    $pendingUsersCount++;
                    $pendingUsers[] = $u;
                }
            }
        }

        if (tableExists($pdo, 'rbac_modules')) {
            $rStmt = $pdo->query('SELECT * FROM `rbac_modules` ORDER BY `id` ASC');
            $rbacModules = $rStmt ? $rStmt->fetchAll() : [];
            $rbacTotalCount = count($rbacModules);
            foreach ($rbacModules as $rm) {
                if ((int)($rm['is_enabled'] ?? 0) === 1) {
                    $rbacEnabledCount++;
                }
            }
        }

        if (tableExists($pdo, 'portal_announcements')) {
            $aStmt = $pdo->query('SELECT * FROM `portal_announcements` ORDER BY `id` DESC');
            $announcements = $aStmt ? $aStmt->fetchAll() : [];
        }

        $tStmt = $pdo->query("
            SELECT TABLE_NAME, ENGINE, TABLE_ROWS, CREATE_TIME, UPDATE_TIME
            FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = DATABASE()
            ORDER BY TABLE_NAME ASC
        ");
        $dbTables = $tStmt ? $tStmt->fetchAll() : [];
        $tableCount = count($dbTables);
        foreach ($dbTables as $tbl) {
            $estimatedRows += (int)($tbl['TABLE_ROWS'] ?? 0);
        }
    } catch (Throwable $e) {
        $dbError = $e->getMessage();
    }
}

$auditSourceFilter = strtolower(trim((string)($_GET['audit_source'] ?? 'all')));
if (!in_array($auditSourceFilter, ['all', 'login', 'attempt', 'audit'], true)) {
    $auditSourceFilter = 'all';
}

$combinedTrail = [];

if ($pdo instanceof PDO) {
    try {
        if (tableExists($pdo, 'login_logs') && ($auditSourceFilter === 'all' || $auditSourceFilter === 'login')) {
            $lCols = getTableCols($pdo, 'login_logs');
            $lOrder = in_array('id', $lCols, true) ? ' ORDER BY `id` DESC' : '';
            $lStmt = $pdo->query("SELECT * FROM `login_logs`{$lOrder} LIMIT 300");

            foreach (($lStmt ? $lStmt->fetchAll() : []) as $row) {
                $actorVal = (string)(
                    $row['email']
                    ?? $row['username']
                    ?? (!empty($row['user_id']) ? 'user #' . (int)$row['user_id'] : '-')
                );
                $roleRaw = trim((string)($row['role'] ?? ''));
                $roleVal = $roleRaw !== '' ? strtoupper($roleRaw) : '-';
                $statusVal = strtoupper(trim((string)($row['status'] ?? 'LOGIN')));
                if ($statusVal === '') {
                    $statusVal = 'LOGIN';
                }

                $detailParts = [];
                $reasonVal = trim((string)($row['reason'] ?? ''));
                $ipVal = trim((string)($row['ip_address'] ?? ''));
                if ($reasonVal !== '') {
                    $detailParts[] = $reasonVal;
                }
                if ($ipVal !== '') {
                    $detailParts[] = 'IP: ' . $ipVal;
                }

                $combinedTrail[] = [
                    'source'     => 'LOGIN',
                    'actor'      => $actorVal !== '' ? $actorVal : '-',
                    'role'       => $roleVal,
                    'event'      => $statusVal,
                    'target'     => 'login_logs' . (!empty($row['user_id']) ? ' (user #' . (int)$row['user_id'] . ')' : ''),
                    'details'    => $detailParts !== [] ? implode(' • ', $detailParts) : '-',
                    'created_at' => (string)($row['created_at'] ?? '-'),
                ];
            }
        }

        if (tableExists($pdo, 'login_attempts') && ($auditSourceFilter === 'all' || $auditSourceFilter === 'attempt')) {
            $attCols = getTableCols($pdo, 'login_attempts');
            $attOrder = in_array('id', $attCols, true) ? ' ORDER BY `id` DESC' : '';
            $attStmt = $pdo->query("SELECT * FROM `login_attempts`{$attOrder} LIMIT 300");

            foreach (($attStmt ? $attStmt->fetchAll() : []) as $row) {
                $actorVal = (string)(
                    $row['email']
                    ?? $row['username']
                    ?? $row['login']
                    ?? (!empty($row['user_id']) ? 'user #' . (int)$row['user_id'] : '-')
                );
                $roleRaw = trim((string)($row['role'] ?? ''));
                $roleVal = $roleRaw !== '' ? strtoupper($roleRaw) : '-';
                $eventVal = strtoupper(trim((string)($row['status'] ?? $row['result'] ?? 'ATTEMPT')));
                if ($eventVal === '') {
                    $eventVal = 'ATTEMPT';
                }

                $detailParts = [];
                $reasonVal = trim((string)($row['reason'] ?? $row['message'] ?? ''));
                $ipVal = trim((string)($row['ip_address'] ?? ''));
                if ($reasonVal !== '') {
                    $detailParts[] = $reasonVal;
                }
                if ($ipVal !== '') {
                    $detailParts[] = 'IP: ' . $ipVal;
                }

                $tsVal = (string)(
                    $row['created_at']
                    ?? $row['attempted_at']
                    ?? $row['logged_at']
                    ?? $row['updated_at']
                    ?? '-'
                );

                $combinedTrail[] = [
                    'source'     => 'ATTEMPT',
                    'actor'      => $actorVal !== '' ? $actorVal : '-',
                    'role'       => $roleVal,
                    'event'      => $eventVal,
                    'target'     => 'login_attempts' . (!empty($row['user_id']) ? ' (user #' . (int)$row['user_id'] . ')' : ''),
                    'details'    => $detailParts !== [] ? implode(' • ', $detailParts) : '-',
                    'created_at' => $tsVal !== '' ? $tsVal : '-',
                ];
            }
        }

        if (tableExists($pdo, 'audit_logs') && ($auditSourceFilter === 'all' || $auditSourceFilter === 'audit')) {
            $aCols = getTableCols($pdo, 'audit_logs');
            $aOrder = in_array('id', $aCols, true) ? ' ORDER BY `id` DESC' : '';
            $aStmt = $pdo->query("SELECT * FROM `audit_logs`{$aOrder} LIMIT 300");

            foreach (($aStmt ? $aStmt->fetchAll() : []) as $row) {
                $actorVal = (string)(
                    $row['actor_email']
                    ?? (!empty($row['actor_user_id']) ? 'user #' . (int)$row['actor_user_id'] : '-')
                );
                $roleRaw = trim((string)($row['actor_role'] ?? ''));
                $roleVal = $roleRaw !== '' ? strtoupper($roleRaw) : '-';
                $actionVal = strtoupper(trim((string)($row['action'] ?? 'ACTION')));

                $targetTable = trim((string)($row['target_table'] ?? ''));
                $targetId = trim((string)($row['target_id'] ?? ''));
                $targetVal = $targetTable !== '' ? $targetTable : 'audit_logs';
                if ($targetId !== '') {
                    $targetVal .= ' (#' . $targetId . ')';
                }

                $detailParts = [];
                $detailsRaw = trim((string)($row['details'] ?? ''));
                $ipVal = trim((string)($row['ip_address'] ?? ''));
                if ($detailsRaw !== '') {
                    $detailParts[] = $detailsRaw;
                }
                if ($ipVal !== '') {
                    $detailParts[] = 'IP: ' . $ipVal;
                }

                $combinedTrail[] = [
                    'source'     => 'AUDIT',
                    'actor'      => $actorVal !== '' ? $actorVal : '-',
                    'role'       => $roleVal,
                    'event'      => $actionVal !== '' ? $actionVal : 'ACTION',
                    'target'     => $targetVal,
                    'details'    => $detailParts !== [] ? implode(' • ', $detailParts) : '-',
                    'created_at' => (string)($row['created_at'] ?? '-'),
                ];
            }
        }

        usort($combinedTrail, static function (array $a, array $b): int {
            return strcmp((string)$b['created_at'], (string)$a['created_at']);
        });
    } catch (Throwable $ignored) {
    }
}

if (isset($_GET['format']) && strtolower((string)$_GET['format']) === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'status' => $dbError === '' ? 'ok' : 'error',
        'tab' => $tab,
        'actor' => [
            'id' => $currentUserId,
            'email' => $currentUserEmail,
            'role' => $currentUserRole,
        ],
        'metrics' => [
            'registered_accounts' => $totalUsers,
            'active_users' => $activeUsersCount,
            'pending_approvals' => $pendingUsersCount,
            'rbac_enabled' => $rbacEnabledCount,
            'rbac_total' => $rbacTotalCount,
            'tables' => $tableCount,
            'estimated_rows' => $estimatedRows,
        ],
        'audit_trail_count' => count($combinedTrail),
        'audit_trail_preview' => array_slice($combinedTrail, 0, 20),
    ], JSON_PRETTY_PRINT);
    exit;
}

$perPage = 10;

$userSearch = trim((string)($_GET['q'] ?? ''));
$userRoleFilter = strtolower(trim((string)($_GET['role_filter'] ?? 'all')));
$filteredUsers = array_values(array_filter($allUsers, static function (array $u) use ($userSearch, $userRoleFilter): bool {
    $r = strtolower(trim((string)($u['role'] ?? '')));
    if ($userRoleFilter !== 'all' && $r !== $userRoleFilter) {
        return false;
    }
    if ($userSearch !== '') {
        $haystack = strtolower(
            (string)($u['id'] ?? '') . ' ' .
            (string)($u['email'] ?? '') . ' ' .
            (string)($u['name'] ?? ($u['full_name'] ?? '')) . ' ' .
            $r
        );
        if (strpos($haystack, strtolower($userSearch)) === false) {
            return false;
        }
    }
    return true;
}));

$usersPage = max(1, (int)($_GET['users_page'] ?? 1));
$usersTotal = count($filteredUsers);
$usersTotalPages = max(1, (int)ceil($usersTotal / $perPage));
if ($usersPage > $usersTotalPages) {
    $usersPage = $usersTotalPages;
}
$usersOffset = ($usersPage - 1) * $perPage;
$usersPageRows = array_slice($filteredUsers, $usersOffset, $perPage);

$notifPage = max(1, (int)($_GET['notif_page'] ?? 1));
$notifTotal = count($pendingUsers);
$notifTotalPages = max(1, (int)ceil($notifTotal / $perPage));
if ($notifPage > $notifTotalPages) {
    $notifPage = $notifTotalPages;
}
$notifOffset = ($notifPage - 1) * $perPage;
$notifPageRows = array_slice($pendingUsers, $notifOffset, $perPage);

$auditPage = max(1, (int)($_GET['audit_page'] ?? 1));
$auditTotal = count($combinedTrail);
$auditTotalPages = max(1, (int)ceil($auditTotal / $perPage));
if ($auditPage > $auditTotalPages) {
    $auditPage = $auditTotalPages;
}
$auditOffset = ($auditPage - 1) * $perPage;
$auditPageRows = array_slice($combinedTrail, $auditOffset, $perPage);

$backupPage = max(1, (int)($_GET['backup_page'] ?? 1));
$backupTotal = count($dbTables);
$backupTotalPages = max(1, (int)ceil($backupTotal / $perPage));
if ($backupPage > $backupTotalPages) {
    $backupPage = $backupTotalPages;
}
$backupOffset = ($backupPage - 1) * $perPage;
$backupPageRows = array_slice($dbTables, $backupOffset, $perPage);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Mithi | System Administration &amp; Security</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Montserrat+Alternates:wght@700;800&family=Montserrat:wght@600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --dark-1: #2F3E50;
            --dark-2: #4B5563;
            --dark-3: #6B7280;
            --brand-1: #9E6F21;
            --brand-2: #D98C1F;
            --light-1: #FFFFFF;
            --light-2: #F4EFE3;
            --light-3: #FAF8F3;
            --border: #E5DEC9;
            --border-strong: #D5CBB3;
            --ok-bg: #E7F6EC;
            --ok-text: #1E6F3D;
            --warn-bg: #FEF3C7;
            --warn-text: #92400E;
            --danger-bg: #FDECEC;
            --danger-text: #A62626;
            --info-bg: #E0F2FE;
            --info-text: #075985;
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
            --ok-bg: #133824;
            --ok-text: #86EFAC;
            --warn-bg: #3D2B0D;
            --warn-text: #FCD34D;
            --danger-bg: #3B161A;
            --danger-text: #FCA5A5;
            --info-bg: #12324A;
            --info-text: #7DD3FC;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            min-height: 100vh;
            background-color: var(--light-3);
            color: var(--dark-1);
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            display: flex;
        }

        .sidebar {
            width: 268px;
            flex-shrink: 0;
            background-color: var(--light-1);
            border-right: 1px solid var(--border);
            padding: 20px 16px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }

        .brand-box {
            display: flex;
            align-items: center;
            gap: 12px;
            background-color: var(--light-2);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 12px;
            margin-bottom: 10px;
        }

        .brand-logo {
            width: 44px;
            height: 44px;
            border-radius: 50%;
            object-fit: cover;
            flex-shrink: 0;
        }

        .brand-name {
            font-family: 'Montserrat Alternates', 'Montserrat', sans-serif;
            font-weight: 800;
            font-size: 18px;
            color: var(--dark-1);
            line-height: 1.1;
        }

        .brand-tagline {
            font-size: 11px;
            font-weight: 600;
            color: var(--brand-1);
            margin-top: 2px;
        }

        .module-caption {
            font-size: 11px;
            color: var(--dark-3);
            line-height: 1.4;
            padding: 0 4px 14px;
            border-bottom: 1px solid var(--border);
            margin-bottom: 14px;
        }

        .nav-section-label {
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: var(--dark-3);
            padding: 10px 10px 6px;
            text-transform: uppercase;
        }

        .nav-link {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 10px 12px;
            border-radius: 10px;
            text-decoration: none;
            color: var(--dark-2);
            font-size: 13px;
            font-weight: 500;
            margin-bottom: 4px;
            border: 1px solid transparent;
        }

        .nav-link:hover {
            background-color: var(--light-2);
            color: var(--dark-1);
        }

        .nav-link.active {
            background-color: var(--light-2);
            border-color: var(--brand-2);
            color: var(--brand-1);
            font-weight: 700;
        }

        .nav-pill {
            font-size: 10px;
            font-weight: 700;
            padding: 2px 7px;
            border-radius: 999px;
            background-color: var(--light-3);
            border: 1px solid var(--border);
            color: var(--brand-1);
        }

        .sidebar-footer {
            border-top: 1px solid var(--border);
            padding-top: 12px;
            font-size: 11px;
            color: var(--dark-3);
            line-height: 1.5;
        }

        .status-dot {
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background-color: #16A34A;
            margin-right: 6px;
        }

        .main-wrap {
            flex: 1;
            min-width: 0;
            padding: 24px 28px;
        }

        .topbar {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 14px;
            margin-bottom: 20px;
        }

        .page-title {
            font-family: 'Montserrat', 'Inter', sans-serif;
            font-size: 22px;
            font-weight: 700;
            color: var(--dark-1);
        }

        .page-sub {
            font-size: 13px;
            color: var(--dark-3);
            margin-top: 2px;
        }

        .topbar-actions {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }

        .session-pill {
            background-color: var(--light-1);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 7px 12px;
            font-size: 12px;
            color: var(--dark-2);
        }

        .session-pill strong {
            color: var(--brand-1);
        }

        .btn-top {
            background-color: var(--light-1);
            border: 1px solid var(--border-strong);
            color: var(--dark-1);
            border-radius: 9px;
            padding: 7px 12px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
        }

        .btn-top:hover {
            background-color: var(--light-2);
        }

        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 14px;
            margin-bottom: 20px;
        }

        @media (max-width: 1100px) {
            .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }

        .kpi-card {
            background-color: var(--light-1);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 16px 18px;
        }

        .kpi-label {
            font-size: 12px;
            color: var(--dark-3);
            font-weight: 600;
            margin-bottom: 6px;
        }

        .kpi-value {
            font-family: 'Montserrat', 'Inter', sans-serif;
            font-size: 24px;
            font-weight: 700;
            color: var(--dark-1);
            margin-bottom: 4px;
        }

        .kpi-sub {
            font-size: 11px;
            color: var(--brand-1);
            font-weight: 600;
        }

        .panel {
            background-color: var(--light-1);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 20px;
            margin-bottom: 18px;
        }

        .panel-header {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 16px;
        }

        .panel-title {
            font-family: 'Montserrat', 'Inter', sans-serif;
            font-size: 16px;
            font-weight: 700;
            color: var(--dark-1);
        }

        .panel-sub {
            font-size: 12px;
            color: var(--dark-3);
            margin-top: 2px;
        }

        .alert {
            border-radius: 10px;
            padding: 11px 14px;
            font-size: 13px;
            margin-bottom: 16px;
        }

        .alert-ok { background-color: var(--ok-bg); color: var(--ok-text); }
        .alert-err { background-color: var(--danger-bg); color: var(--danger-text); }

        .filter-row {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }

        input[type="text"], select, textarea {
            padding: 8px 11px;
            border-radius: 9px;
            border: 1px solid var(--border-strong);
            background-color: var(--light-3);
            color: var(--dark-1);
            font-family: 'Inter', sans-serif;
            font-size: 12px;
        }

        .btn {
            padding: 7px 12px;
            border-radius: 8px;
            border: 1px solid var(--border-strong);
            background-color: var(--light-2);
            color: var(--dark-1);
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
        }

        .btn-primary {
            background-color: var(--brand-2);
            border-color: var(--brand-2);
            color: #FFFFFF;
        }

        .btn-primary:hover { background-color: var(--brand-1); }

        .btn-ok {
            background-color: var(--ok-bg);
            border-color: transparent;
            color: var(--ok-text);
        }

        .btn-danger {
            background-color: var(--danger-bg);
            border-color: transparent;
            color: var(--danger-text);
        }

        .table-wrap {
            width: 100%;
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 12px;
        }

        th {
            text-align: left;
            padding: 10px 12px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.04em;
            color: var(--dark-3);
            text-transform: uppercase;
            border-bottom: 1px solid var(--border);
        }

        td {
            padding: 11px 12px;
            border-bottom: 1px solid var(--border);
            color: var(--dark-1);
            vertical-align: middle;
        }

        tr:hover td {
            background-color: var(--light-3);
        }

        .badge {
            display: inline-block;
            padding: 3px 9px;
            border-radius: 999px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.03em;
            text-transform: uppercase;
        }

        .badge-ok { background-color: var(--ok-bg); color: var(--ok-text); }
        .badge-warn { background-color: var(--warn-bg); color: var(--warn-text); }
        .badge-danger { background-color: var(--danger-bg); color: var(--danger-text); }
        .badge-info { background-color: var(--info-bg); color: var(--info-text); }
        .badge-neutral { background-color: var(--light-2); color: var(--dark-2); border: 1px solid var(--border); }

        .pagination-bar {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            margin-top: 14px;
            font-size: 12px;
            color: var(--dark-3);
        }

        .pagination-links {
            display: flex;
            align-items: center;
            gap: 6px;
        }
    </style>
</head>
<body>
    <aside class="sidebar">
        <div>
            <div class="brand-box">
                <img class="brand-logo" src="mithi_circle_logo.png" alt="Mithi logo">
                <div>
                    <div class="brand-name">Mithi</div>
                    <div class="brand-tagline">Tara na, Sis!</div>
                </div>
            </div>
            <div class="module-caption">
                Module 12 • System Administration &amp; Security<br>
                Group 12 — Dava &amp; Monzon
            </div>

            <div class="nav-section-label">Overview</div>
            <a class="nav-link <?= $tab === 'dashboard' ? 'active' : '' ?>" href="admin_dashboard.php?tab=dashboard">
                <span>Dashboard</span>
                <span class="nav-pill">LIVE</span>
            </a>

            <div class="nav-section-label">System Administrator</div>
            <a class="nav-link <?= $tab === 'users' ? 'active' : '' ?>" href="admin_dashboard.php?tab=users">
                <span>Centralized Users</span>
                <span class="nav-pill"><?= $totalUsers ?></span>
            </a>
            <a class="nav-link <?= $tab === 'notifications' ? 'active' : '' ?>" href="admin_dashboard.php?tab=notifications">
                <span>Notifications</span>
                <span class="nav-pill"><?= $pendingUsersCount ?></span>
            </a>
            <a class="nav-link <?= $tab === 'audit' ? 'active' : '' ?>" href="admin_dashboard.php?tab=audit">
                <span>Login &amp; Audit Trail</span>
            </a>
            <a class="nav-link <?= $tab === 'settings' ? 'active' : '' ?>" href="admin_dashboard.php?tab=settings">
                <span>Settings &amp; Announcements</span>
            </a>
            <a class="nav-link <?= $tab === 'backups' ? 'active' : '' ?>" href="admin_dashboard.php?tab=backups">
                <span>Backup Monitoring</span>
            </a>

            <?php if ($isSuperAdmin): ?>
                <div class="nav-section-label">Super Administrator</div>
                <a class="nav-link <?= $tab === 'rbac' ? 'active' : '' ?>" href="admin_dashboard.php?tab=rbac">
                    <span>RBAC, Permissions &amp; Modules</span>
                    <span class="nav-pill">SUPER</span>
                </a>
            <?php endif; ?>
        </div>

        <div class="sidebar-footer">
            <div><span class="status-dot"></span>Live Database Sync</div>
            <div>Privileged RBAC verified for <?= htmlspecialchars(strtoupper($currentUserRole)) ?></div>
            <div>Controller: admin_dashboard.php</div>
        </div>
    </aside>

    <main class="main-wrap">
        <div class="topbar">
            <div>
                <div class="page-title">System Administration &amp; Security</div>
                <div class="page-sub">Supporting local sellers and shoppers across the Mithi marketplace ecosystem</div>
            </div>
            <div class="topbar-actions">
                <div class="session-pill">
                    Signed in as <strong><?= htmlspecialchars($currentUserEmail) ?></strong>
                    (<?= htmlspecialchars($currentUserName) ?> • #<?= $currentUserId ?>, <?= htmlspecialchars(strtoupper($currentUserRole)) ?>)
                </div>
                <button type="button" class="btn-top" id="dashThemeBtn" onclick="toggleDashTheme()">Dark Mode</button>
                <a class="btn-top" href="admin_dashboard.php?tab=<?= urlencode($tab) ?>&format=json" target="_blank">JSON Output</a>
                <a class="btn-top" href="logout.php">Logout</a>
            </div>
        </div>

        <?php if ($dbError !== ''): ?>
            <div class="alert alert-err">Database error: <?= htmlspecialchars($dbError) ?></div>
        <?php endif; ?>
        <?php if ($flashSuccess !== ''): ?>
            <div class="alert alert-ok"><?= htmlspecialchars($flashSuccess) ?></div>
        <?php endif; ?>
        <?php if ($flashError !== ''): ?>
            <div class="alert alert-err"><?= htmlspecialchars($flashError) ?></div>
        <?php endif; ?>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Registered Accounts</div>
                <div class="kpi-value"><?= $totalUsers ?></div>
                <div class="kpi-sub">Synced with mithi_v2.users</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Active Users</div>
                <div class="kpi-value"><?= $activeUsersCount ?></div>
                <div class="kpi-sub"><?= $pendingUsersCount ?> pending admin approval</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">RBAC &amp; Module Access</div>
                <div class="kpi-value"><?= $rbacEnabledCount ?> / <?= $rbacTotalCount ?></div>
                <div class="kpi-sub">Module 12 features mapped</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Backup &amp; Security</div>
                <div class="kpi-value"><?= $dbError === '' ? 'Operational' : 'Degraded' ?></div>
                <div class="kpi-sub"><?= $tableCount ?> tables • <?= $estimatedRows ?> est. rows</div>
            </div>
        </div>

        <?php if ($tab === 'dashboard'): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Recent Security &amp; Activity Overview</div>
                        <div class="panel-sub">Latest sign-ins (login_logs, login_attempts) and administrative changes (audit_logs)</div>
                    </div>
                    <a class="btn" href="admin_dashboard.php?tab=audit">Open Full Trail</a>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Source</th>
                                <th>Actor / Account</th>
                                <th>Role</th>
                                <th>Event / Status</th>
                                <th>Target</th>
                                <th>Details</th>
                                <th>Timestamp</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach (array_slice($combinedTrail, 0, 10) as $ev): ?>
                                <?php
                                $srcBadge = $ev['source'] === 'AUDIT' ? 'badge-info' : ($ev['source'] === 'ATTEMPT' ? 'badge-warn' : 'badge-neutral');
                                $st = strtoupper((string)$ev['event']);
                                $evBadge = in_array($st, ['SUCCESS', 'APPROVE_USER', 'CREATE_ANNOUNCEMENT'], true)
                                    ? 'badge-ok'
                                    : (in_array($st, ['FAILED', 'REJECT_USER'], true) ? 'badge-danger' : 'badge-warn');
                                ?>
                                <tr>
                                    <td><span class="badge <?= $srcBadge ?>"><?= htmlspecialchars($ev['source']) ?></span></td>
                                    <td><strong><?= htmlspecialchars($ev['actor']) ?></strong></td>
                                    <td><?= htmlspecialchars($ev['role']) ?></td>
                                    <td><span class="badge <?= $evBadge ?>"><?= htmlspecialchars($ev['event']) ?></span></td>
                                    <td><?= htmlspecialchars($ev['target']) ?></td>
                                    <td><?= htmlspecialchars($ev['details']) ?></td>
                                    <td><?= htmlspecialchars($ev['created_at']) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if ($combinedTrail === []): ?>
                                <tr><td colspan="7">No security or audit events recorded yet.</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

        <?php elseif ($tab === 'users'): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Centralized User Management</div>
                        <div class="panel-sub">Manage active/inactive states and role assignments across mithi_v2.users</div>
                    </div>
                    <form method="GET" action="admin_dashboard.php" class="filter-row">
                        <input type="hidden" name="tab" value="users">
                        <input type="text" name="q" placeholder="Search ID, email, or role..." value="<?= htmlspecialchars($userSearch) ?>">
                        <select name="role_filter" onchange="this.form.submit()">
                            <option value="all" <?= $userRoleFilter === 'all' ? 'selected' : '' ?>>All Roles</option>
                            <option value="super_admin" <?= $userRoleFilter === 'super_admin' ? 'selected' : '' ?>>Super Admin</option>
                            <option value="admin" <?= $userRoleFilter === 'admin' ? 'selected' : '' ?>>Admin</option>
                            <option value="seller" <?= $userRoleFilter === 'seller' ? 'selected' : '' ?>>Seller</option>
                            <option value="customer" <?= $userRoleFilter === 'customer' ? 'selected' : '' ?>>Customer</option>
                        </select>
                        <button type="submit" class="btn btn-primary">Filter</button>
                    </form>
                </div>

                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>Account</th>
                                <th>Role</th>
                                <th>Status</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($usersPageRows as $u): ?>
                                <?php
                                $uid = (int)($u['id'] ?? 0);
                                $uEmail = (string)($u['email'] ?? ('user #' . $uid));
                                $uRole = strtolower(trim((string)($u['role'] ?? 'customer')));
                                $uStatus = strtolower(trim((string)($u['status'] ?? '')));
                                $isAct = array_key_exists('is_active', $u) ? ((int)($u['is_active'] ?? 0) === 1) : ($uStatus === 'active');
                                ?>
                                <tr>
                                    <td>#<?= $uid ?></td>
                                    <td><strong><?= htmlspecialchars($uEmail) ?></strong></td>
                                    <td><span class="badge badge-neutral"><?= htmlspecialchars(strtoupper($uRole)) ?></span></td>
                                    <td>
                                        <?php if ($isAct): ?>
                                            <span class="badge badge-ok">ACTIVE</span>
                                        <?php else: ?>
                                            <span class="badge badge-warn"><?= htmlspecialchars(strtoupper($uStatus !== '' ? $uStatus : 'INACTIVE')) ?></span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <div class="filter-row">
                                            <form method="POST" action="admin_dashboard.php?tab=users">
                                                <input type="hidden" name="return_tab" value="users">
                                                <input type="hidden" name="action" value="toggle_user_active">
                                                <input type="hidden" name="target_user_id" value="<?= $uid ?>">
                                                <button type="submit" class="btn <?= $isAct ? 'btn-danger' : 'btn-ok' ?>">
                                                    <?= $isAct ? 'Deactivate' : 'Activate' ?>
                                                </button>
                                            </form>
                                            <?php if ($isSuperAdmin): ?>
                                                <form method="POST" action="admin_dashboard.php?tab=users" class="filter-row">
                                                    <input type="hidden" name="return_tab" value="users">
                                                    <input type="hidden" name="action" value="update_user_role">
                                                    <input type="hidden" name="target_user_id" value="<?= $uid ?>">
                                                    <select name="new_role">
                                                        <?php foreach (['customer', 'seller', 'admin', 'super_admin'] as $rOpt): ?>
                                                            <option value="<?= $rOpt ?>" <?= $uRole === $rOpt ? 'selected' : '' ?>><?= strtoupper($rOpt) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                    <button type="submit" class="btn">Save Role</button>
                                                </form>
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if ($usersPageRows === []): ?>
                                <tr><td colspan="5">No matching user accounts found.</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <div class="pagination-bar">
                    <span>Showing <?= $usersTotal === 0 ? 0 : ($usersOffset + 1) ?>–<?= min($usersOffset + $perPage, $usersTotal) ?> of <?= $usersTotal ?> (Page <?= $usersPage ?> of <?= $usersTotalPages ?>)</span>
                    <div class="pagination-links">
                        <?php $baseUsersUrl = 'admin_dashboard.php?tab=users&q=' . urlencode($userSearch) . '&role_filter=' . urlencode($userRoleFilter); ?>
                        <?php if ($usersPage > 1): ?>
                            <a class="btn" href="<?= $baseUsersUrl . '&users_page=' . ($usersPage - 1) ?>">Previous</a>
                        <?php endif; ?>
                        <?php if ($usersPage < $usersTotalPages): ?>
                            <a class="btn" href="<?= $baseUsersUrl . '&users_page=' . ($usersPage + 1) ?>">Next</a>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

        <?php elseif ($tab === 'notifications'): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Pending Admin &amp; Super Admin Approval Queue</div>
                        <div class="panel-sub">Review newly registered administrative accounts awaiting activation</div>
                    </div>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>Applicant Email</th>
                                <th>Requested Role</th>
                                <th>Status</th>
                                <th>Decision</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($notifPageRows as $pu): ?>
                                <?php $puid = (int)($pu['id'] ?? 0); ?>
                                <tr>
                                    <td>#<?= $puid ?></td>
                                    <td><strong><?= htmlspecialchars((string)($pu['email'] ?? '-')) ?></strong></td>
                                    <td><span class="badge badge-info"><?= htmlspecialchars(strtoupper((string)($pu['role'] ?? 'admin'))) ?></span></td>
                                    <td><span class="badge badge-warn">PENDING</span></td>
                                    <td>
                                        <div class="filter-row">
                                            <form method="POST" action="admin_dashboard.php?tab=notifications">
                                                <input type="hidden" name="return_tab" value="notifications">
                                                <input type="hidden" name="action" value="approve_user">
                                                <input type="hidden" name="target_user_id" value="<?= $puid ?>">
                                                <button type="submit" class="btn btn-ok">Approve</button>
                                            </form>
                                            <form method="POST" action="admin_dashboard.php?tab=notifications">
                                                <input type="hidden" name="return_tab" value="notifications">
                                                <input type="hidden" name="action" value="reject_user">
                                                <input type="hidden" name="target_user_id" value="<?= $puid ?>">
                                                <button type="submit" class="btn btn-danger">Reject</button>
                                            </form>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if ($notifPageRows === []): ?>
                                <tr><td colspan="5">No pending admin or super admin sign-up approvals.</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <div class="pagination-bar">
                    <span>Showing <?= $notifTotal === 0 ? 0 : ($notifOffset + 1) ?>–<?= min($notifOffset + $perPage, $notifTotal) ?> of <?= $notifTotal ?> (Page <?= $notifPage ?> of <?= $notifTotalPages ?>)</span>
                    <div class="pagination-links">
                        <?php if ($notifPage > 1): ?>
                            <a class="btn" href="admin_dashboard.php?tab=notifications&notif_page=<?= $notifPage - 1 ?>">Previous</a>
                        <?php endif; ?>
                        <?php if ($notifPage < $notifTotalPages): ?>
                            <a class="btn" href="admin_dashboard.php?tab=notifications&notif_page=<?= $notifPage + 1 ?>">Next</a>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

        <?php elseif ($tab === 'audit'): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Login &amp; Security Audit Trail</div>
                        <div class="panel-sub">Unified stream across login_logs, login_attempts, and audit_logs in mithi_v2</div>
                    </div>
                    <form method="GET" action="admin_dashboard.php" class="filter-row">
                        <input type="hidden" name="tab" value="audit">
                        <select name="audit_source" onchange="this.form.submit()">
                            <option value="all" <?= $auditSourceFilter === 'all' ? 'selected' : '' ?>>All Events</option>
                            <option value="login" <?= $auditSourceFilter === 'login' ? 'selected' : '' ?>>Login Logs (login_logs)</option>
                            <option value="attempt" <?= $auditSourceFilter === 'attempt' ? 'selected' : '' ?>>Login Attempts (login_attempts)</option>
                            <option value="audit" <?= $auditSourceFilter === 'audit' ? 'selected' : '' ?>>Admin / DB Actions (audit_logs)</option>
                        </select>
                    </form>
                </div>

                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Source</th>
                                <th>Actor / Account</th>
                                <th>Role</th>
                                <th>Event / Status</th>
                                <th>Target</th>
                                <th>Details</th>
                                <th>Timestamp</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($auditPageRows as $ev): ?>
                                <?php
                                $srcBadge = $ev['source'] === 'AUDIT' ? 'badge-info' : ($ev['source'] === 'ATTEMPT' ? 'badge-warn' : 'badge-neutral');
                                $st = strtoupper((string)$ev['event']);
                                $evBadge = in_array($st, ['SUCCESS', 'APPROVE_USER', 'CREATE_ANNOUNCEMENT'], true)
                                    ? 'badge-ok'
                                    : (in_array($st, ['FAILED', 'REJECT_USER'], true) ? 'badge-danger' : 'badge-warn');
                                ?>
                                <tr>
                                    <td><span class="badge <?= $srcBadge ?>"><?= htmlspecialchars($ev['source']) ?></span></td>
                                    <td><strong><?= htmlspecialchars($ev['actor']) ?></strong></td>
                                    <td><?= htmlspecialchars($ev['role']) ?></td>
                                    <td><span class="badge <?= $evBadge ?>"><?= htmlspecialchars($ev['event']) ?></span></td>
                                    <td><?= htmlspecialchars($ev['target']) ?></td>
                                    <td><?= htmlspecialchars($ev['details']) ?></td>
                                    <td><?= htmlspecialchars($ev['created_at']) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if ($auditPageRows === []): ?>
                                <tr><td colspan="7">No events match the selected audit filter.</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <div class="pagination-bar">
                    <span>Showing <?= $auditTotal === 0 ? 0 : ($auditOffset + 1) ?>–<?= min($auditOffset + $perPage, $auditTotal) ?> of <?= $auditTotal ?> (Page <?= $auditPage ?> of <?= $auditTotalPages ?>)</span>
                    <div class="pagination-links">
                        <?php $baseAuditUrl = 'admin_dashboard.php?tab=audit&audit_source=' . urlencode($auditSourceFilter); ?>
                        <?php if ($auditPage > 1): ?>
                            <a class="btn" href="<?= $baseAuditUrl . '&audit_page=' . ($auditPage - 1) ?>">Previous</a>
                        <?php endif; ?>
                        <?php if ($auditPage < $auditTotalPages): ?>
                            <a class="btn" href="<?= $baseAuditUrl . '&audit_page=' . ($auditPage + 1) ?>">Next</a>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

        <?php elseif ($tab === 'settings'): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Publish System Announcement</div>
                        <div class="panel-sub">Broadcast maintenance windows or policy notices across Mithi</div>
                    </div>
                </div>
                <form method="POST" action="admin_dashboard.php?tab=settings" style="display:grid; gap:10px; max-width:620px;">
                    <input type="hidden" name="return_tab" value="settings">
                    <input type="hidden" name="action" value="create_announcement">
                    <input type="text" name="announcement_title" placeholder="Announcement title" required>
                    <textarea name="announcement_body" rows="3" placeholder="Announcement details..." required></textarea>
                    <div>
                        <button type="submit" class="btn btn-primary">Publish Announcement</button>
                    </div>
                </form>
            </div>

            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Published Announcements</div>
                        <div class="panel-sub">Toggle active visibility of system-wide bulletins</div>
                    </div>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>Title</th>
                                <th>Message</th>
                                <th>Author</th>
                                <th>Status</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($announcements as $ann): ?>
                                <?php $annActive = (int)($ann['is_active'] ?? 0) === 1; ?>
                                <tr>
                                    <td>#<?= (int)$ann['id'] ?></td>
                                    <td><strong><?= htmlspecialchars((string)$ann['title']) ?></strong></td>
                                    <td><?= htmlspecialchars((string)$ann['body']) ?></td>
                                    <td><?= htmlspecialchars((string)($ann['author_label'] ?? '-')) ?></td>
                                    <td><span class="badge <?= $annActive ? 'badge-ok' : 'badge-neutral' ?>"><?= $annActive ? 'ACTIVE' : 'HIDDEN' ?></span></td>
                                    <td>
                                        <form method="POST" action="admin_dashboard.php?tab=settings">
                                            <input type="hidden" name="return_tab" value="settings">
                                            <input type="hidden" name="action" value="toggle_announcement">
                                            <input type="hidden" name="announcement_id" value="<?= (int)$ann['id'] ?>">
                                            <button type="submit" class="btn"><?= $annActive ? 'Hide' : 'Show' ?></button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if ($announcements === []): ?>
                                <tr><td colspan="6">No announcements published yet.</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

        <?php elseif ($tab === 'backups'): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">Database Schema &amp; Backup Health (mithi_v2)</div>
                        <div class="panel-sub">Live table inventory and estimated row counts from TiDB Cloud</div>
                    </div>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Table Name</th>
                                <th>Engine</th>
                                <th>Estimated Rows</th>
                                <th>Created</th>
                                <th>Updated</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($backupPageRows as $tbl): ?>
                                <tr>
                                    <td><strong><?= htmlspecialchars((string)($tbl['TABLE_NAME'] ?? '-')) ?></strong></td>
                                    <td><?= htmlspecialchars((string)($tbl['ENGINE'] ?? 'InnoDB')) ?></td>
                                    <td><?= (int)($tbl['TABLE_ROWS'] ?? 0) ?></td>
                                    <td><?= htmlspecialchars((string)($tbl['CREATE_TIME'] ?? '-')) ?></td>
                                    <td><?= htmlspecialchars((string)($tbl['UPDATE_TIME'] ?? '-')) ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <div class="pagination-bar">
                    <span>Showing <?= $backupTotal === 0 ? 0 : ($backupOffset + 1) ?>–<?= min($backupOffset + $perPage, $backupTotal) ?> of <?= $backupTotal ?> (Page <?= $backupPage ?> of <?= $backupTotalPages ?>)</span>
                    <div class="pagination-links">
                        <?php if ($backupPage > 1): ?>
                            <a class="btn" href="admin_dashboard.php?tab=backups&backup_page=<?= $backupPage - 1 ?>">Previous</a>
                        <?php endif; ?>
                        <?php if ($backupPage < $backupTotalPages): ?>
                            <a class="btn" href="admin_dashboard.php?tab=backups&backup_page=<?= $backupPage + 1 ?>">Next</a>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

        <?php elseif ($tab === 'rbac' && $isSuperAdmin): ?>
            <div class="panel">
                <div class="panel-header">
                    <div>
                        <div class="panel-title">RBAC Permissions &amp; Module Governance</div>
                        <div class="panel-sub">Super Admin controls for enabling or locking Module 12 security capabilities</div>
                    </div>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Module Key</th>
                                <th>Module Name</th>
                                <th>Allowed Roles</th>
                                <th>State</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($rbacModules as $mod): ?>
                                <?php $modOn = (int)($mod['is_enabled'] ?? 0) === 1; ?>
                                <tr>
                                    <td><code><?= htmlspecialchars((string)$mod['module_key']) ?></code></td>
                                    <td><strong><?= htmlspecialchars((string)$mod['module_name']) ?></strong></td>
                                    <td><?= htmlspecialchars((string)$mod['allowed_roles']) ?></td>
                                    <td><span class="badge <?= $modOn ? 'badge-ok' : 'badge-danger' ?>"><?= $modOn ? 'ENABLED' : 'LOCKED' ?></span></td>
                                    <td>
                                        <form method="POST" action="admin_dashboard.php?tab=rbac">
                                            <input type="hidden" name="return_tab" value="rbac">
                                            <input type="hidden" name="action" value="toggle_rbac_module">
                                            <input type="hidden" name="module_id" value="<?= (int)$mod['id'] ?>">
                                            <button type="submit" class="btn"><?= $modOn ? 'Disable' : 'Enable' ?></button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        <?php endif; ?>
    </main>

    <script>
        function applyDashTheme(isDark) {
            document.body.classList.toggle('dark-mode', isDark);
            const btn = document.getElementById('dashThemeBtn');
            if (btn) btn.textContent = isDark ? 'Light Mode' : 'Dark Mode';
        }
        function toggleDashTheme() {
            const next = !document.body.classList.contains('dark-mode');
            localStorage.setItem('mithi_dark_mode', next ? '1' : '0');
            applyDashTheme(next);
        }
        const savedDashTheme = localStorage.getItem('mithi_dark_mode');
        applyDashTheme(savedDashTheme === '1');
    </script>
</body>
</html>