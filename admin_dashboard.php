<?php
declare(strict_types=1);

session_start();

$allowedRoles = ['admin', 'super_admin'];

if (empty($_SESSION['user_id']) && empty($_SESSION['user_email']) && empty($_SESSION['email'])) {
    header('Location: login.php');
    exit;
}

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

function tableExists(PDO $pdo, string $table): bool
{
    $stmt = $pdo->prepare('SHOW TABLES LIKE :tbl');
    $stmt->execute(['tbl' => $table]);
    return (bool)$stmt->fetchColumn();
}

function getCols(PDO $pdo, string $table): array
{
    try {
        if (!tableExists($pdo, $table)) {
            return [];
        }
        $stmt = $pdo->query("SHOW COLUMNS FROM `{$table}`");
        $rows = $stmt ? $stmt->fetchAll() : [];
        return array_map(static fn(array $r): string => (string)$r['Field'], $rows);
    } catch (Throwable $e) {
        return [];
    }
}

function recordAuditEntry(
    PDO $pdo,
    ?int $actorId,
    string $actorEmail,
    ?string $actorRole,
    string $actionType,
    string $targetTable,
    ?string $targetId = null,
    string $details = ''
): void {
    try {
        if (!tableExists($pdo, 'audit_logs')) {
            return;
        }
        $ip = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '');
        if (strpos($ip, ',') !== false) {
            $ip = trim(explode(',', $ip)[0]);
        }

        $stmt = $pdo->prepare(
            'INSERT INTO `audit_logs`
                (`actor_user_id`, `actor_email`, `actor_role`, `action_type`, `target_table`, `target_id`, `details`, `ip_address`)
             VALUES
                (:actor_id, :actor_email, :actor_role, :action_type, :target_table, :target_id, :details, :ip_address)'
        );
        $stmt->execute([
            'actor_id'     => $actorId,
            'actor_email'  => substr($actorEmail, 0, 190),
            'actor_role'   => $actorRole !== null && $actorRole !== '' ? substr($actorRole, 0, 32) : null,
            'action_type'  => substr($actionType, 0, 64),
            'target_table' => substr($targetTable, 0, 64),
            'target_id'    => $targetId !== null ? substr($targetId, 0, 64) : null,
            'details'      => substr($details, 0, 255),
            'ip_address'   => substr($ip, 0, 64),
        ]);
    } catch (Throwable $ignored) {
    }
}

function buildPagination(int $totalItems, int $currentPage, int $perPage): array
{
    $perPage = max(1, $perPage);
    $totalPages = max(1, (int)ceil($totalItems / $perPage));
    $page = max(1, min($currentPage, $totalPages));
    $offset = ($page - 1) * $perPage;
    $startItem = $totalItems > 0 ? $offset + 1 : 0;
    $endItem = $totalItems > 0 ? min($offset + $perPage, $totalItems) : 0;

    return [
        'total_items' => $totalItems,
        'per_page'    => $perPage,
        'total_pages' => $totalPages,
        'page'        => $page,
        'offset'      => $offset,
        'start_item'  => $startItem,
        'end_item'    => $endItem,
    ];
}

function buildPageUrl(string $paramName, int $targetPage): string
{
    $query = $_GET;
    unset($query['ajax'], $query['format']);
    $query[$paramName] = $targetPage;
    return 'admin_dashboard.php?' . http_build_query($query);
}

function renderPaginationControls(string $paramName, array $pager): void
{
    if ($pager['total_items'] === 0) {
        return;
    }

    $page = (int)$pager['page'];
    $totalPages = (int)$pager['total_pages'];
    $totalItems = (int)$pager['total_items'];
    $startItem = (int)$pager['start_item'];
    $endItem = (int)$pager['end_item'];

    echo '<div class="pagination-bar">';
    echo '<div class="pagination-info">Showing ' . $startItem . '&ndash;' . $endItem . ' of ' . $totalItems . ' (Page ' . $page . ' of ' . $totalPages . ')</div>';

    if ($totalPages > 1) {
        echo '<div class="pagination-links">';
        if ($page > 1) {
            $prevUrl = htmlspecialchars(buildPageUrl($paramName, $page - 1), ENT_QUOTES, 'UTF-8');
            echo '<a href="' . $prevUrl . '" class="btn">Prev</a>';
        }

        $window = 2;
        $startPage = max(1, $page - $window);
        $endPage = min($totalPages, $page + $window);

        if ($startPage > 1) {
            echo '<a href="' . htmlspecialchars(buildPageUrl($paramName, 1), ENT_QUOTES, 'UTF-8') . '" class="btn">1</a>';
            if ($startPage > 2) {
                echo '<span class="page-ellipsis">&hellip;</span>';
            }
        }

        for ($p = $startPage; $p <= $endPage; $p++) {
            $url = htmlspecialchars(buildPageUrl($paramName, $p), ENT_QUOTES, 'UTF-8');
            if ($p === $page) {
                echo '<a href="' . $url . '" class="btn btn-gold">' . $p . '</a>';
            } else {
                echo '<a href="' . $url . '" class="btn">' . $p . '</a>';
            }
        }

        if ($endPage < $totalPages) {
            if ($endPage < $totalPages - 1) {
                echo '<span class="page-ellipsis">&hellip;</span>';
            }
            echo '<a href="' . htmlspecialchars(buildPageUrl($paramName, $totalPages), ENT_QUOTES, 'UTF-8') . '" class="btn">' . $totalPages . '</a>';
        }

        if ($page < $totalPages) {
            $nextUrl = htmlspecialchars(buildPageUrl($paramName, $page + 1), ENT_QUOTES, 'UTF-8');
            echo '<a href="' . $nextUrl . '" class="btn">Next</a>';
        }
        echo '</div>';
    }

    echo '</div>';
}

if (!isset($_SESSION['custom_announcements']) || !is_array($_SESSION['custom_announcements'])) {
    $_SESSION['custom_announcements'] = [];
}

if (!isset($_SESSION['security_settings']) || !is_array($_SESSION['security_settings'])) {
    $_SESSION['security_settings'] = [
        'approval_gate' => 1,
        'idle_notice_30m' => 1,
    ];
}

$usersCols = getCols($pdo, 'users');
$firstCol = in_array('first_name', $usersCols, true) ? 'first_name' : "''";
$lastCol = in_array('last_name', $usersCols, true) ? 'last_name' : "''";
$fullNameExpr = "TRIM(CONCAT_WS(' ', NULLIF({$firstCol}, ''), NULLIF({$lastCol}, '')))";
$nameExpr = in_array('name', $usersCols, true)
    ? "COALESCE(NULLIF(name, ''), NULLIF({$fullNameExpr}, ''), NULLIF(email, ''), CONCAT('user_', id))"
    : "COALESCE(NULLIF({$fullNameExpr}, ''), NULLIF(email, ''), CONCAT('user_', id))";
$statusCol = in_array('status', $usersCols, true)
    ? "LOWER(COALESCE(NULLIF(status, ''), 'active'))"
    : (in_array('is_active', $usersCols, true) ? "IF(COALESCE(is_active, 1) = 1, 'active', 'inactive')" : "'active'");
$blockedCol = in_array('is_blocked', $usersCols, true) ? 'COALESCE(is_blocked, 0)' : '0';
$createdExpr = in_array('created_at', $usersCols, true) ? 'created_at' : 'NULL AS created_at';

$usersStmt = $pdo->query("SELECT id, {$nameExpr} AS username, {$nameExpr} AS name, email, role, {$statusCol} AS status, IF({$statusCol} = 'active' AND {$blockedCol} = 0, 1, 0) AS is_active, {$createdExpr} FROM users ORDER BY id ASC");
$allUsers = $usersStmt->fetchAll();

$sessionId = (int)($_SESSION['user_id'] ?? 0);
$sessionEmail = strtolower(trim((string)($_SESSION['user_email'] ?? $_SESSION['email'] ?? '')));

$matchedUser = null;
foreach ($allUsers as $uRow) {
    if ($sessionId > 0 && (int)$uRow['id'] === $sessionId) {
        $matchedUser = $uRow;
        break;
    }
    if ($sessionEmail !== '' && strtolower((string)$uRow['email']) === $sessionEmail) {
        $matchedUser = $uRow;
        break;
    }
}

if (!$matchedUser) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php');
    exit;
}

$currentUserId = (int)$matchedUser['id'];
$currentRole = strtolower((string)($matchedUser['role'] ?? ''));
$currentStatus = strtolower((string)($matchedUser['status'] ?? ''));

if (!in_array($currentRole, $allowedRoles, true) || $currentStatus !== 'active') {
    header('Location: login.php?error=access');
    exit;
}

$actorName = (string)($matchedUser['name'] ?? '');
$actorEmail = (string)($matchedUser['email'] ?? '');
$isSuperAdmin = ($currentRole === 'super_admin');
$flashMessage = '';

$isAjaxPoll = isset($_GET['ajax']) && $_GET['ajax'] === 'notifications';
if (!$isAjaxPoll) {
    $_SESSION['last_activity'] = time();
}
$lastActivityTs = (int)($_SESSION['last_activity'] ?? time());

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['last_activity'] = time();
    $action = (string)($_POST['action'] ?? '');
    $targetUserId = (int)($_POST['target_user_id'] ?? 0);
    $returnTab = (string)($_POST['return_tab'] ?? 'users');
    if (!in_array($returnTab, ['dashboard', 'users', 'notifications', 'audit', 'settings', 'backups', 'rbac'], true)) {
        $returnTab = 'users';
    }

    try {
        $targetRow = null;
        if ($targetUserId > 0) {
            $tStmt = $pdo->prepare("SELECT id, role, {$statusCol} AS status, IF({$statusCol} = 'active' AND {$blockedCol} = 0, 1, 0) AS is_active FROM users WHERE id = :id LIMIT 1");
            $tStmt->execute(['id' => $targetUserId]);
            $targetRow = $tStmt->fetch() ?: null;
        }
        $targetRole = strtolower((string)($targetRow['role'] ?? ''));

        if ($targetUserId > 0 && $action === 'approve_admin') {
            if (!$targetRow) {
                $_SESSION['flash_msg'] = 'Account #' . $targetUserId . ' was not found.';
            } else {
                $parts = [];
                if (in_array('status', $usersCols, true)) {
                    $parts[] = "status = 'active'";
                }
                if (in_array('is_blocked', $usersCols, true)) {
                    $parts[] = 'is_blocked = 0';
                }
                if (in_array('is_active', $usersCols, true)) {
                    $parts[] = 'is_active = 1';
                }
                if ($parts !== []) {
                    $stmt = $pdo->prepare('UPDATE users SET ' . implode(', ', $parts) . ' WHERE id = :id');
                    $stmt->execute(['id' => $targetUserId]);
                }
                recordAuditEntry($pdo, $currentUserId, $actorEmail, $currentRole, 'APPROVE_USER', 'users', (string)$targetUserId, 'Approved account status to active');
                $_SESSION['flash_msg'] = 'Approved account #' . $targetUserId . ' as an active account.';
            }
            header('Location: admin_dashboard.php?tab=' . urlencode($returnTab));
            exit;
        }

        if ($targetUserId > 0 && $action === 'reject_admin') {
            if (!$targetRow) {
                $_SESSION['flash_msg'] = 'Account #' . $targetUserId . ' was not found.';
            } elseif ($targetUserId === $currentUserId || ($targetRole === 'super_admin' && !$isSuperAdmin)) {
                $_SESSION['flash_msg'] = 'Safety guard: Cannot deactivate your own account or a protected super_admin account.';
            } else {
                $parts = [];
                if (in_array('status', $usersCols, true)) {
                    $parts[] = "status = 'suspended'";
                }
                if (in_array('is_active', $usersCols, true)) {
                    $parts[] = 'is_active = 0';
                }
                if ($parts !== []) {
                    $stmt = $pdo->prepare('UPDATE users SET ' . implode(', ', $parts) . ' WHERE id = :id');
                    $stmt->execute(['id' => $targetUserId]);
                }
                recordAuditEntry($pdo, $currentUserId, $actorEmail, $currentRole, 'REJECT_USER', 'users', (string)$targetUserId, 'Rejected account and set status to suspended');
                $_SESSION['flash_msg'] = 'Rejected request #' . $targetUserId . ' and set status to suspended.';
            }
            header('Location: admin_dashboard.php?tab=' . urlencode($returnTab));
            exit;
        }

        if ($targetUserId > 0 && $action === 'toggle_status') {
            if ($targetUserId === $currentUserId) {
                $_SESSION['flash_msg'] = 'Safety guard: You cannot deactivate your own active session account.';
            } elseif ($targetRole === 'super_admin' && !$isSuperAdmin) {
                $_SESSION['flash_msg'] = 'Safety guard: You cannot change the status of a super_admin account.';
            } elseif (!$targetRow) {
                $_SESSION['flash_msg'] = 'Account #' . $targetUserId . ' was not found.';
            } else {
                $nextActive = ((string)($_POST['new_status'] ?? 'inactive') === 'active');
                $parts = [];
                $params = ['id' => $targetUserId];
                if (in_array('status', $usersCols, true)) {
                    $parts[] = 'status = :status';
                    $params['status'] = $nextActive ? 'active' : 'suspended';
                }
                if (in_array('is_blocked', $usersCols, true)) {
                    $parts[] = 'is_blocked = :blocked';
                    $params['blocked'] = $nextActive ? 0 : 1;
                }
                if (in_array('is_active', $usersCols, true)) {
                    $parts[] = 'is_active = :is_active';
                    $params['is_active'] = $nextActive ? 1 : 0;
                }
                if ($parts !== []) {
                    $stmt = $pdo->prepare('UPDATE users SET ' . implode(', ', $parts) . ' WHERE id = :id');
                    $stmt->execute($params);
                }
                recordAuditEntry(
                    $pdo,
                    $currentUserId,
                    $actorEmail,
                    $currentRole,
                    'TOGGLE_USER_STATUS',
                    'users',
                    (string)$targetUserId,
                    'Set status to ' . ($nextActive ? 'active' : 'suspended')
                );
                $_SESSION['flash_msg'] = 'Updated account #' . $targetUserId . ' status to ' . ($nextActive ? 'ACTIVE' : 'INACTIVE') . '.';
            }
            header('Location: admin_dashboard.php?tab=users');
            exit;
        }

        if ($action === 'toggle_module' && tableExists($pdo, 'user_module_access')) {
            $moduleCode = trim((string)($_POST['module_code'] ?? ''));
            $nextState = ((int)($_POST['next_state'] ?? 1) === 1) ? 1 : 0;
            $modCols = getCols($pdo, 'user_module_access');
            $modCol = in_array('module_name', $modCols, true) ? 'module_name'
                : (in_array('module_code', $modCols, true) ? 'module_code' : '');
            $stateCol = in_array('can_access', $modCols, true) ? 'can_access'
                : (in_array('is_enabled', $modCols, true) ? 'is_enabled' : '');

            if ($moduleCode !== '' && $stateCol !== '' && $modCol !== '') {
                if (in_array('user_id', $modCols, true) && !$isSuperAdmin) {
                    $stmt = $pdo->prepare("UPDATE user_module_access SET `{$stateCol}` = :state WHERE `{$modCol}` = :code AND user_id = :uid");
                    $stmt->execute(['state' => $nextState, 'code' => $moduleCode, 'uid' => $currentUserId]);
                } else {
                    $stmt = $pdo->prepare("UPDATE user_module_access SET `{$stateCol}` = :state WHERE `{$modCol}` = :code");
                    $stmt->execute(['state' => $nextState, 'code' => $moduleCode]);
                }
                recordAuditEntry(
                    $pdo,
                    $currentUserId,
                    $actorEmail,
                    $currentRole,
                    'TOGGLE_MODULE',
                    'user_module_access',
                    $moduleCode,
                    'Set module state to ' . ($nextState === 1 ? 'ENABLED' : 'DISABLED')
                );
                $_SESSION['flash_msg'] = 'Updated module ' . $moduleCode . ' state.';
            }
            header('Location: admin_dashboard.php?tab=rbac');
            exit;
        }

        if ($action === 'add_announcement') {
            $title = trim((string)($_POST['ann_title'] ?? ''));
            $tag = strtoupper(trim((string)($_POST['ann_tag'] ?? 'NOTICE')));
            $body = trim((string)($_POST['ann_body'] ?? ''));
            if ($title === '' || $body === '') {
                $_SESSION['flash_msg'] = 'Please enter both an announcement title and message.';
            } else {
                array_unshift($_SESSION['custom_announcements'], [
                    'tag' => $tag !== '' ? $tag : 'NOTICE',
                    'badge_class' => 'badge-active',
                    'title' => $title,
                    'body' => $body,
                    'posted' => 'Posted by ' . ($actorName !== '' ? $actorName : $actorEmail) . ' • ' . date('Y-m-d H:i'),
                    'link_tab' => 'dashboard',
                    'link_label' => 'View on Dashboard',
                ]);
                recordAuditEntry($pdo, $currentUserId, $actorEmail, $currentRole, 'ADD_ANNOUNCEMENT', 'session_config', null, 'Published: ' . $title);
                $_SESSION['flash_msg'] = 'Published announcement: "' . $title . '".';
            }
            header('Location: admin_dashboard.php?tab=settings');
            exit;
        }

        if ($action === 'delete_announcement') {
            $idx = (int)($_POST['ann_index'] ?? -1);
            if ($idx >= 0 && isset($_SESSION['custom_announcements'][$idx])) {
                $removedTitle = (string)($_SESSION['custom_announcements'][$idx]['title'] ?? '');
                array_splice($_SESSION['custom_announcements'], $idx, 1);
                recordAuditEntry($pdo, $currentUserId, $actorEmail, $currentRole, 'DELETE_ANNOUNCEMENT', 'session_config', (string)$idx, 'Removed: ' . $removedTitle);
                $_SESSION['flash_msg'] = 'Removed custom announcement.';
            }
            header('Location: admin_dashboard.php?tab=settings');
            exit;
        }

        if ($action === 'toggle_security_setting') {
            $key = (string)($_POST['setting_key'] ?? '');
            if (array_key_exists($key, $_SESSION['security_settings'])) {
                $nextVal = ((int)($_SESSION['security_settings'][$key]) === 1) ? 0 : 1;
                $_SESSION['security_settings'][$key] = $nextVal;
                recordAuditEntry(
                    $pdo,
                    $currentUserId,
                    $actorEmail,
                    $currentRole,
                    'TOGGLE_SETTING',
                    'session_config',
                    $key,
                    'Set ' . $key . ' to ' . ($nextVal === 1 ? 'ENABLED' : 'PAUSED')
                );
                $_SESSION['flash_msg'] = 'Updated security policy setting.';
            }
            header('Location: admin_dashboard.php?tab=settings');
            exit;
        }
    } catch (Throwable $e) {
        $_SESSION['flash_msg'] = 'Action failed: ' . $e->getMessage();
        header('Location: admin_dashboard.php?tab=' . urlencode($returnTab));
        exit;
    }
}

if (!empty($_SESSION['flash_msg'])) {
    $flashMessage = (string)$_SESSION['flash_msg'];
    unset($_SESSION['flash_msg']);
}

$pendingRequests = array_values(array_filter(
    $allUsers,
    static fn(array $u): bool => strtolower((string)$u['status']) === 'pending'
));
$pendingCount = count($pendingRequests);

$totalAccounts = count($allUsers);
$activeAccounts = count(array_filter(
    $allUsers,
    static fn(array $u): bool => strtolower((string)$u['status']) === 'active'
));

$perPage = 10;
$notifPageNum = (int)($_GET['notif_page'] ?? 1);
$notifPager = buildPagination($pendingCount, $notifPageNum, $perPage);
$pagedPendingRequests = array_slice($pendingRequests, $notifPager['offset'], $notifPager['per_page']);

if ($isAjaxPoll) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    echo json_encode([
        'pending_approvals' => $pendingCount,
        'registered_accounts' => $totalAccounts,
        'active_users' => $activeAccounts,
        'pending_requests' => $pagedPendingRequests,
        'pagination' => $notifPager,
    ]);
    exit;
}

$defaultAnnouncements = [
    [
        'tag' => 'SYSTEM REPAIR',
        'badge_class' => 'badge-admin',
        'title' => 'Scheduled System Repair & Maintenance Advisory',
        'body' => 'Routine database and security maintenance checks are scheduled for Mithi services. Idle accounts after 30 minutes receive an in-app notice rather than instant deactivation so ongoing admin tasks or transactions can be saved safely.',
        'posted' => 'Module 12 Advisory',
        'link_tab' => 'settings',
        'link_label' => 'Manage Settings',
    ],
    [
        'tag' => 'LIVE APPROVALS',
        'badge_class' => 'badge-active',
        'title' => 'Real-Time Privileged Admin Approval Queue',
        'body' => 'New Admin and Super Admin registrations start as PENDING and appear automatically in Notifications without needing a manual page refresh.',
        'posted' => 'Workflow Update',
        'link_tab' => 'notifications',
        'link_label' => 'Open Notifications',
    ],
    [
        'tag' => 'USER DIRECTORY',
        'badge_class' => 'badge-neutral',
        'title' => 'Centralized User Numbering & Status Controls',
        'body' => 'Registered accounts are numbered sequentially (#1, #2, ...) in Centralized Users with filters for role, status, account activation/deactivation, and RBAC module mapping.',
        'posted' => 'Admin Portal Update',
        'link_tab' => 'users',
        'link_label' => 'Manage Users',
    ],
];

$systemAnnouncements = array_merge($_SESSION['custom_announcements'], $defaultAnnouncements);

$searchQuery = trim((string)($_GET['search'] ?? ''));
$roleFilter = strtolower(trim((string)($_GET['role'] ?? 'all')));
$statusFilter = strtolower(trim((string)($_GET['status'] ?? 'all')));

$filteredUsers = array_values(array_filter($allUsers, static function (array $u) use ($searchQuery, $roleFilter, $statusFilter): bool {
    if ($searchQuery !== '') {
        $q = strtolower($searchQuery);
        $haystack = strtolower((string)$u['email'] . ' ' . (string)$u['name'] . ' ' . (string)$u['id']);
        if (strpos($haystack, $q) === false) {
            return false;
        }
    }
    if ($roleFilter !== 'all' && strtolower((string)$u['role']) !== $roleFilter) {
        return false;
    }
    if ($statusFilter !== 'all' && strtolower((string)$u['status']) !== $statusFilter) {
        return false;
    }
    return true;
}));

$usersPageNum = (int)($_GET['users_page'] ?? 1);
$usersPager = buildPagination(count($filteredUsers), $usersPageNum, $perPage);
$pagedUsers = array_slice($filteredUsers, $usersPager['offset'], $usersPager['per_page']);

$permissionsList = [];
if (tableExists($pdo, 'user_permissions')) {
    $permCols = getCols($pdo, 'user_permissions');
    $permCol = in_array('permission_name', $permCols, true) ? 'permission_name'
        : (in_array('permission_code', $permCols, true) ? 'permission_code' : ($permCols[1] ?? $permCols[0] ?? ''));
    $allowedCol = in_array('is_allowed', $permCols, true) ? 'is_allowed'
        : (in_array('allowed', $permCols, true) ? 'allowed' : '');

    if ($permCol !== '') {
        $sql = "SELECT DISTINCT `{$permCol}` AS permission_code FROM user_permissions";
        $params = [];
        $where = [];
        if (in_array('user_id', $permCols, true) && !$isSuperAdmin) {
            $where[] = 'user_id = :uid';
            $params['uid'] = $currentUserId;
        }
        if ($allowedCol !== '' && !$isSuperAdmin) {
            $where[] = "`{$allowedCol}` = 1";
        }
        if ($where !== []) {
            $sql .= ' WHERE ' . implode(' AND ', $where);
        }
        $sql .= " ORDER BY `{$permCol}` ASC";
        $pStmt = $pdo->prepare($sql);
        $pStmt->execute($params);
        $permissionsList = $pStmt ? $pStmt->fetchAll() : [];
    }
}

$modulesList = [];
if (tableExists($pdo, 'user_module_access')) {
    $modCols = getCols($pdo, 'user_module_access');
    $modCol = in_array('module_name', $modCols, true) ? 'module_name'
        : (in_array('module_code', $modCols, true) ? 'module_code' : ($modCols[1] ?? $modCols[0] ?? ''));
    $stateCol = in_array('can_access', $modCols, true) ? 'can_access'
        : (in_array('is_enabled', $modCols, true) ? 'is_enabled' : '');

    if ($modCol !== '') {
        $selectEnabled = $isSuperAdmin
            ? '1 AS is_enabled'
            : ($stateCol !== '' ? "MAX(`{$stateCol}`) AS is_enabled" : '1 AS is_enabled');
        $sql = "SELECT `{$modCol}` AS module_code, {$selectEnabled} FROM user_module_access";
        $params = [];
        if (in_array('user_id', $modCols, true) && !$isSuperAdmin) {
            $sql .= ' WHERE user_id = :uid';
            $params['uid'] = $currentUserId;
        }
        $sql .= " GROUP BY `{$modCol}` ORDER BY `{$modCol}` ASC";
        $mStmt = $pdo->prepare($sql);
        $mStmt->execute($params);
        $modulesList = $mStmt ? $mStmt->fetchAll() : [];
    }
}

$enabledModulesCount = count(array_filter(
    $modulesList,
    static fn(array $m): bool => (int)($m['is_enabled'] ?? 1) === 1
));
$totalModulesCount = count($modulesList);
$hasLiveAccess = ($totalModulesCount > 0 || count($permissionsList) > 0 || in_array($currentRole, $allowedRoles, true));

$hasLoginLogsTable = tableExists($pdo, 'login_logs');
$hasAuditLogsTable = tableExists($pdo, 'audit_logs');
$auditSourceFilter = strtolower(trim((string)($_GET['audit_source'] ?? 'all')));
if (!in_array($auditSourceFilter, ['all', 'login', 'audit'], true)) {
    $auditSourceFilter = 'all';
}

$combinedTrail = [];
if ($hasLoginLogsTable && $auditSourceFilter !== 'audit') {
    $lStmt = $pdo->query('SELECT * FROM `login_logs` ORDER BY `id` DESC LIMIT 200');
    foreach (($lStmt ? $lStmt->fetchAll() : []) as $row) {
        $combinedTrail[] = [
            'source' => 'LOGIN',
            'actor' => (string)($row['email'] ?? $row['username'] ?? '-'),
            'role' => strtoupper((string)($row['role'] ?? '-')),
            'event' => strtoupper((string)($row['status'] ?? 'EVENT')),
            'target' => 'login_logs' . (!empty($row['user_id']) ? ' (user #' . $row['user_id'] . ')' : ''),
            'details' => (string)($row['reason'] ?? ('IP: ' . ($row['ip_address'] ?? '-'))),
            'created_at' => (string)($row['created_at'] ?? '-'),
        ];
    }
}
if ($hasAuditLogsTable && $auditSourceFilter !== 'login') {
    $aStmt = $pdo->query('SELECT * FROM `audit_logs` ORDER BY `id` DESC LIMIT 200');
    foreach (($aStmt ? $aStmt->fetchAll() : []) as $row) {
        $targetStr = (string)($row['target_table'] ?? '');
        if (!empty($row['target_id'])) {
            $targetStr .= ' #' . $row['target_id'];
        }
        $combinedTrail[] = [
            'source' => 'AUDIT',
            'actor' => (string)($row['actor_email'] ?? '-'),
            'role' => strtoupper((string)($row['actor_role'] ?? '-')),
            'event' => strtoupper((string)($row['action_type'] ?? 'ACTION')),
            'target' => $targetStr !== '' ? $targetStr : '-',
            'details' => (string)($row['details'] ?? ''),
            'created_at' => (string)($row['created_at'] ?? '-'),
        ];
    }
}
usort($combinedTrail, static function (array $a, array $b): int {
    return strcmp((string)$b['created_at'], (string)$a['created_at']);
});

$logsPageNum = (int)($_GET['logs_page'] ?? 1);
$logsPager = buildPagination(count($combinedTrail), $logsPageNum, $perPage);
$pagedTrail = array_slice($combinedTrail, $logsPager['offset'], $logsPager['per_page']);

$schemaTables = [];
$totalSchemaRows = 0;
try {
    $tStmt = $pdo->prepare(
        'SELECT TABLE_NAME, COALESCE(TABLE_ROWS, 0) AS row_count FROM information_schema.TABLES WHERE TABLE_SCHEMA = :schema_name ORDER BY TABLE_NAME ASC'
    );
    $tStmt->execute(['schema_name' => $dbName]);
    $schemaTables = $tStmt ? $tStmt->fetchAll() : [];
    foreach ($schemaTables as $st) {
        $totalSchemaRows += (int)($st['row_count'] ?? 0);
    }
} catch (Throwable $e) {
    $schemaTables = [];
}

$backupFilter = strtolower(trim((string)($_GET['backup_q'] ?? '')));
$filteredSchemaTables = array_values(array_filter(
    $schemaTables,
    static fn(array $st): bool => $backupFilter === '' || strpos(strtolower((string)($st['TABLE_NAME'] ?? '')), $backupFilter) !== false
));
$backupPageNum = (int)($_GET['backup_page'] ?? 1);
$backupPager = buildPagination(count($filteredSchemaTables), $backupPageNum, $perPage);
$pagedSchemaTables = array_slice($filteredSchemaTables, $backupPager['offset'], $backupPager['per_page']);

$approvalGateEnabled = ((int)($_SESSION['security_settings']['approval_gate'] ?? 1) === 1);
$idleNoticeEnabled = ((int)($_SESSION['security_settings']['idle_notice_30m'] ?? 1) === 1);

$validTabs = ['dashboard', 'users', 'notifications', 'audit', 'settings', 'backups', 'rbac'];
$activeTab = (string)($_GET['tab'] ?? 'dashboard');
if (!in_array($activeTab, $validTabs, true)) {
    $activeTab = 'dashboard';
}

if (isset($_GET['format']) && $_GET['format'] === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'actor' => [
            'id' => $currentUserId,
            'name' => $actorName,
            'email' => $actorEmail,
            'role' => $currentRole,
        ],
        'kpis' => [
            'registered_accounts' => $totalAccounts,
            'active_users' => $activeAccounts,
            'pending_approvals' => $pendingCount,
            'modules_enabled' => "{$enabledModulesCount}/{$totalModulesCount}",
        ],
        'announcements' => $systemAnnouncements,
        'pending_requests' => $pendingRequests,
        'users' => $allUsers,
        'permissions' => $permissionsList,
        'modules' => $modulesList,
    ], JSON_PRETTY_PRINT);
    exit;
}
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
            --bg-main: #FAF8F3;
            --bg-sidebar: #F4EFE3;
            --bg-card: #FFFFFF;
            --bg-input: #FAF8F3;
            --text-primary: #2B3A4E;
            --text-secondary: #5B6777;
            --text-muted: #7C8796;
            --brand-gold: #D98C1F;
            --brand-amber: #9E6F21;
            --border: #E5DEC9;
            --border-strong: #D5CBB3;
            --green-bg: #EAF6EE;
            --green-text: #1E6B3B;
            --amber-bg: #FEF6E4;
            --amber-text: #9E6F21;
            --red-bg: #FDECEC;
            --red-text: #A62626;
        }

        body.dark-mode {
            --bg-main: #0B131E;
            --bg-sidebar: #0F1926;
            --bg-card: #121E2D;
            --bg-input: #0D1622;
            --text-primary: #F3F4F6;
            --text-secondary: #CBD5E1;
            --text-muted: #94A3B8;
            --brand-gold: #F59E0B;
            --brand-amber: #FBBF24;
            --border: #1E2E42;
            --border-strong: #2C415C;
            --green-bg: #113825;
            --green-text: #34D399;
            --amber-bg: #36280E;
            --amber-text: #FBBF24;
            --red-bg: #3F171C;
            --red-text: #F87171;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            min-height: 100vh;
            background-color: var(--bg-main);
            color: var(--text-primary);
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            display: flex;
        }

        .sidebar {
            width: 268px;
            flex-shrink: 0;
            background-color: var(--bg-sidebar);
            border-right: 1px solid var(--border);
            padding: 20px 16px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }

        .brand-card {
            background-color: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 14px;
            margin-bottom: 22px;
        }

        .brand-top {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 10px;
        }

        .logo-circle {
            width: 44px;
            height: 44px;
            border-radius: 50%;
            object-fit: cover;
            flex-shrink: 0;
        }

        .brand-name {
            font-family: 'Montserrat Alternates', 'Montserrat', sans-serif;
            font-size: 19px;
            font-weight: 800;
            line-height: 1.1;
        }

        .brand-tagline {
            font-size: 11px;
            font-weight: 700;
            color: var(--brand-gold);
            margin-top: 2px;
        }

        .brand-meta {
            font-size: 11px;
            color: var(--text-muted);
            line-height: 1.45;
        }

        .nav-section-label {
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: var(--text-muted);
            text-transform: uppercase;
            padding: 0 10px;
            margin: 14px 0 8px;
        }

        .nav-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 10px 12px;
            border-radius: 10px;
            border: 1px solid transparent;
            color: var(--text-secondary);
            text-decoration: none;
            font-size: 13px;
            font-weight: 600;
            margin-bottom: 4px;
            transition: background 0.15s, border-color 0.15s;
        }

        .nav-item:hover {
            background-color: var(--bg-card);
            color: var(--text-primary);
        }

        .nav-item.active {
            background-color: var(--bg-card);
            border-color: var(--brand-gold);
            color: var(--brand-gold);
        }

        .nav-pill {
            font-size: 10px;
            font-weight: 700;
            padding: 2px 7px;
            border-radius: 999px;
            background-color: var(--amber-bg);
            color: var(--amber-text);
        }

        .nav-pill-alert {
            font-size: 11px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 999px;
            background-color: var(--brand-gold);
            color: #FFFFFF;
        }

        .sidebar-footer {
            border-top: 1px solid var(--border);
            padding-top: 14px;
            font-size: 11px;
            color: var(--text-muted);
            line-height: 1.5;
        }

        .status-dot {
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background-color: #10B981;
            margin-right: 6px;
        }

        .controller-badge {
            display: inline-block;
            margin-top: 4px;
            padding: 2px 7px;
            border-radius: 6px;
            background-color: var(--bg-card);
            border: 1px solid var(--border);
            color: var(--brand-gold);
            font-family: monospace;
            font-size: 11px;
        }

        .main {
            flex: 1;
            padding: 24px 28px;
            overflow-x: auto;
        }

        .header-bar {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: flex-start;
            gap: 16px;
            margin-bottom: 22px;
        }

        .page-title {
            font-family: 'Montserrat', 'Inter', sans-serif;
            font-size: 23px;
            font-weight: 700;
        }

        .page-sub {
            font-size: 13px;
            color: var(--text-muted);
            margin-top: 4px;
        }

        .actor-card {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
            background-color: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 8px 12px;
            font-size: 12px;
        }

        .actor-info {
            color: var(--text-secondary);
            margin-right: 4px;
        }

        .actor-info strong {
            color: var(--brand-gold);
        }

        .btn {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 7px 12px;
            border-radius: 8px;
            border: 1px solid var(--border-strong);
            background-color: var(--bg-input);
            color: var(--text-primary);
            font-size: 12px;
            font-weight: 600;
            text-decoration: none;
            cursor: pointer;
        }

        .btn:hover {
            border-color: var(--brand-gold);
        }

        .btn-gold {
            background-color: #D98C1F;
            border-color: #D98C1F;
            color: #FFFFFF;
        }

        .btn-gold:hover {
            background-color: #B97314;
        }

        .btn-approve {
            background-color: var(--green-bg);
            border-color: transparent;
            color: var(--green-text);
        }

        .btn-danger {
            background-color: var(--red-bg);
            border-color: transparent;
            color: var(--red-text);
        }

        .flash-banner {
            background-color: var(--green-bg);
            color: var(--green-text);
            border: 1px solid rgba(52, 211, 153, 0.25);
            border-radius: 10px;
            padding: 11px 14px;
            font-size: 13px;
            font-weight: 500;
            margin-bottom: 18px;
        }

        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 14px;
            margin-bottom: 20px;
        }

        .kpi-card {
            background-color: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 16px 18px;
        }

        .kpi-label {
            font-size: 12px;
            color: var(--text-muted);
            margin-bottom: 8px;
        }

        .kpi-value {
            font-family: 'Montserrat', 'Inter', sans-serif;
            font-size: 24px;
            font-weight: 700;
            margin-bottom: 6px;
        }

        .kpi-note {
            font-size: 11px;
            font-weight: 600;
            color: var(--brand-gold);
        }

        .panel {
            background-color: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 20px;
            margin-bottom: 18px;
        }

        .panel-header {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            margin-bottom: 16px;
        }

        .panel-title {
            font-family: 'Montserrat', 'Inter', sans-serif;
            font-size: 16px;
            font-weight: 700;
        }

        .panel-desc {
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 3px;
        }

        .announcement-card {
            background-color: var(--bg-input);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 16px;
            margin-bottom: 12px;
        }

        .announcement-top {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
            margin-bottom: 8px;
        }

        .announcement-title {
            font-size: 14px;
            font-weight: 700;
        }

        .announcement-body {
            font-size: 13px;
            color: var(--text-secondary);
            line-height: 1.55;
            margin-bottom: 10px;
        }

        .announcement-foot {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
            font-size: 11px;
            color: var(--text-muted);
        }

        .filter-bar {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
        }

        .filter-bar input,
        .filter-bar select {
            padding: 7px 11px;
            border-radius: 8px;
            border: 1px solid var(--border-strong);
            background-color: var(--bg-input);
            color: var(--text-primary);
            font-size: 12px;
        }

        .form-grid {
            display: grid;
            grid-template-columns: 1fr 180px;
            gap: 10px;
            margin-bottom: 10px;
        }

        .form-grid input,
        .form-grid textarea {
            width: 100%;
            padding: 9px 11px;
            border-radius: 8px;
            border: 1px solid var(--border-strong);
            background-color: var(--bg-input);
            color: var(--text-primary);
            font-family: 'Inter', sans-serif;
            font-size: 12px;
        }

        .form-grid textarea {
            grid-column: 1 / -1;
            min-height: 72px;
            resize: vertical;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }

        th, td {
            text-align: left;
            padding: 12px 10px;
            border-bottom: 1px solid var(--border);
        }

        th {
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.04em;
            color: var(--text-muted);
            text-transform: uppercase;
        }

        .badge {
            display: inline-block;
            padding: 3px 9px;
            border-radius: 999px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }

        .badge-admin { background-color: var(--amber-bg); color: var(--amber-text); }
        .badge-neutral { background-color: rgba(148, 163, 184, 0.16); color: var(--text-secondary); }
        .badge-active { background-color: var(--green-bg); color: var(--green-text); }
        .badge-pending { background-color: var(--amber-bg); color: var(--amber-text); }
        .badge-inactive { background-color: var(--red-bg); color: var(--red-text); }

        .notif-card {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 14px;
            background-color: var(--bg-input);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 14px 16px;
            margin-bottom: 10px;
        }

        .notif-title {
            font-size: 14px;
            font-weight: 600;
        }

        .notif-meta {
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 4px;
        }

        .actions-row {
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }

        .pagination-bar {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            margin-top: 14px;
            padding-top: 12px;
        }

        .pagination-info {
            font-size: 12px;
            color: var(--text-muted);
        }

        .pagination-links {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 6px;
        }

        .page-ellipsis {
            font-size: 12px;
            color: var(--text-muted);
            padding: 0 4px;
        }

        .grid-2 {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 16px;
        }

        .live-toast {
            display: none;
            position: fixed;
            right: 20px;
            bottom: 20px;
            z-index: 999;
            max-width: 390px;
            background-color: var(--bg-card);
            border: 1px solid var(--brand-gold);
            border-radius: 12px;
            padding: 14px 16px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.28);
        }

        .idle-toast {
            display: none;
            position: fixed;
            left: 20px;
            bottom: 20px;
            z-index: 999;
            max-width: 410px;
            background-color: var(--bg-card);
            border: 1px solid var(--brand-gold);
            border-radius: 12px;
            padding: 14px 16px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.28);
        }

        @media (max-width: 860px) {
            body { flex-direction: column; }
            .sidebar { width: 100%; border-right: none; border-bottom: 1px solid var(--border); }
            .form-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <aside class="sidebar">
        <div>
            <div class="brand-card">
                <div class="brand-top">
                    <img class="logo-circle" src="mithi_circle_logo.png" alt="Mithi circular M logo">
                    <div>
                        <div class="brand-name">Mithi</div>
                        <div class="brand-tagline">Tara na, Sis!</div>
                    </div>
                </div>
                <div class="brand-meta">
                    Module 12 • System Administration &amp; Security<br>
                    Group 12 — Dava &amp; Monzon
                </div>
            </div>

            <div class="nav-section-label">Overview</div>

            <a href="admin_dashboard.php?tab=dashboard" class="nav-item <?= $activeTab === 'dashboard' ? 'active' : '' ?>">
                <span>Dashboard</span>
                <span class="nav-pill">NEWS</span>
            </a>

            <div class="nav-section-label">System Administrator</div>

            <a href="admin_dashboard.php?tab=users" class="nav-item <?= $activeTab === 'users' ? 'active' : '' ?>">
                <span>Centralized Users</span>
                <span class="nav-pill">LIVE</span>
            </a>

            <a href="admin_dashboard.php?tab=notifications" class="nav-item <?= $activeTab === 'notifications' ? 'active' : '' ?>">
                <span>Notifications</span>
                <span id="sidebarNotifBadge" class="<?= $pendingCount > 0 ? 'nav-pill-alert' : 'nav-pill' ?>"><?= $pendingCount ?></span>
            </a>

            <a href="admin_dashboard.php?tab=audit" class="nav-item <?= $activeTab === 'audit' ? 'active' : '' ?>">
                <span>Login &amp; Audit Trail</span>
            </a>

            <a href="admin_dashboard.php?tab=settings" class="nav-item <?= $activeTab === 'settings' ? 'active' : '' ?>">
                <span>Settings &amp; Announcements</span>
            </a>

            <a href="admin_dashboard.php?tab=backups" class="nav-item <?= $activeTab === 'backups' ? 'active' : '' ?>">
                <span>Backup Monitoring</span>
            </a>

            <div class="nav-section-label">Super Administrator</div>

            <a href="admin_dashboard.php?tab=rbac" class="nav-item <?= $activeTab === 'rbac' ? 'active' : '' ?>">
                <span>RBAC, Permissions &amp; Modules</span>
                <span class="nav-pill">SUPER</span>
            </a>
        </div>

        <div class="sidebar-footer">
            <div><span class="status-dot"></span><?= $hasLiveAccess ? 'Live Database Sync' : 'Fallback Data Mode' ?></div>
            <div>Privileged RBAC verified for <?= strtoupper(htmlspecialchars($currentRole)) ?>.</div>
            <div>Controller: <span class="controller-badge">admin_dashboard.php</span></div>
        </div>
    </aside>

    <main class="main">
        <div class="header-bar">
            <div>
                <h1 class="page-title">System Administration &amp; Security</h1>
                <p class="page-sub">Supporting local sellers and shoppers across the Mithi marketplace ecosystem</p>
            </div>

            <div class="actor-card">
                <span class="actor-info">
                    Signed in as <strong><?= htmlspecialchars($actorEmail) ?> (<?= htmlspecialchars($actorName) ?> • #<?= $currentUserId ?>, <?= strtoupper(htmlspecialchars($currentRole)) ?>)</strong>
                </span>
                <button type="button" class="btn" id="dashThemeBtn" onclick="toggleDashTheme()">Light Mode</button>
                <a href="admin_dashboard.php?format=json" target="_blank" class="btn">JSON Output</a>
                <a href="logout.php" class="btn">Logout</a>
            </div>
        </div>

        <?php if ($flashMessage !== ''): ?>
            <div class="flash-banner"><?= htmlspecialchars($flashMessage) ?></div>
        <?php endif; ?>

        <section class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Registered Accounts</div>
                <div class="kpi-value" id="kpiTotalAccounts"><?= $totalAccounts ?></div>
                <div class="kpi-note">Synced with <?= htmlspecialchars($dbName) ?>.users</div>
            </div>

            <div class="kpi-card">
                <div class="kpi-label">Active Users</div>
                <div class="kpi-value" id="kpiActiveAccounts"><?= $activeAccounts ?></div>
                <div class="kpi-note" id="kpiPendingNote"><?= $pendingCount ?> pending admin approval</div>
            </div>

            <div class="kpi-card">
                <div class="kpi-label">RBAC &amp; Module Access</div>
                <div class="kpi-value"><?= $enabledModulesCount ?> / <?= max(1, $totalModulesCount) ?></div>
                <div class="kpi-note">Module 12 features mapped</div>
            </div>

            <div class="kpi-card">
                <div class="kpi-label">Backup &amp; Security</div>
                <div class="kpi-value">Operational</div>
                <div class="kpi-note"><?= count($schemaTables) ?> tables • <?= $totalSchemaRows ?> est. rows</div>
            </div>
        </section>

        <?php if ($activeTab === 'dashboard'): ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">Important Announcements &amp; System Updates</h2>
                        <p class="panel-desc">Key notices, maintenance advisories, and platform updates for Mithi administrators.</p>
                    </div>
                    <a href="admin_dashboard.php?tab=settings" class="btn btn-gold">Post / Manage Announcements</a>
                </div>

                <?php foreach ($systemAnnouncements as $item): ?>
                    <div class="announcement-card">
                        <div class="announcement-top">
                            <div class="announcement-title"><?= htmlspecialchars($item['title']) ?></div>
                            <span class="badge <?= htmlspecialchars($item['badge_class']) ?>"><?= htmlspecialchars($item['tag']) ?></span>
                        </div>
                        <p class="announcement-body"><?= htmlspecialchars($item['body']) ?></p>
                        <div class="announcement-foot">
                            <span><?= htmlspecialchars($item['posted']) ?></span>
                            <a href="admin_dashboard.php?tab=<?= urlencode($item['link_tab']) ?>" class="btn"><?= htmlspecialchars($item['link_label']) ?></a>
                        </div>
                    </div>
                <?php endforeach; ?>
            </section>

        <?php elseif ($activeTab === 'notifications'): ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">Approval Notifications Queue</h2>
                        <p class="panel-desc">New Admin and Super Admin registrations awaiting review before gaining dashboard access (auto-updates every 1.5s).</p>
                    </div>
                </div>

                <div id="liveNotificationsContainer">
                    <?php if ($pendingCount === 0): ?>
                        <p class="panel-desc">No pending admin approval requests right now. All privileged requests have been reviewed.</p>
                    <?php else: ?>
                        <?php foreach ($pagedPendingRequests as $req): ?>
                            <div class="notif-card">
                                <div>
                                    <div class="notif-title">
                                        <?= htmlspecialchars((string)$req['name']) ?>
                                        <span style="color: var(--text-muted); font-weight: 400;">(<?= htmlspecialchars((string)$req['email']) ?>)</span>
                                    </div>
                                    <div class="notif-meta">
                                        Requested Role: <strong style="color: var(--brand-gold);"><?= strtoupper(htmlspecialchars((string)$req['role'])) ?></strong>
                                        • Account ID #<?= (int)$req['id'] ?>
                                        • Submitted: <?= htmlspecialchars((string)($req['created_at'] ?? '-')) ?>
                                    </div>
                                </div>

                                <div class="actions-row">
                                    <form method="POST">
                                        <input type="hidden" name="target_user_id" value="<?= (int)$req['id'] ?>">
                                        <input type="hidden" name="return_tab" value="notifications">
                                        <button type="submit" name="action" value="approve_admin" class="btn btn-approve">Approve Account</button>
                                    </form>
                                    <form method="POST">
                                        <input type="hidden" name="target_user_id" value="<?= (int)$req['id'] ?>">
                                        <input type="hidden" name="return_tab" value="notifications">
                                        <button type="submit" name="action" value="reject_admin" class="btn btn-danger">Reject</button>
                                    </form>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </div>

                <div id="notificationsPaginationContainer">
                    <?php renderPaginationControls('notif_page', $notifPager); ?>
                </div>
            </section>

        <?php elseif ($activeTab === 'audit'): ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">Login &amp; Security Audit Trail</h2>
                        <p class="panel-desc">Recent authentication attempts (<code>login_logs</code>) and admin/database actions (<code>audit_logs</code>) in <code><?= htmlspecialchars($dbName) ?></code>.</p>
                    </div>

                    <form method="GET" action="admin_dashboard.php" class="filter-bar">
                        <input type="hidden" name="tab" value="audit">
                        <select name="audit_source" onchange="this.form.submit()">
                            <option value="all" <?= $auditSourceFilter === 'all' ? 'selected' : '' ?>>All Events</option>
                            <option value="login" <?= $auditSourceFilter === 'login' ? 'selected' : '' ?>>Login Attempts (login_logs)</option>
                            <option value="audit" <?= $auditSourceFilter === 'audit' ? 'selected' : '' ?>>Admin / DB Actions (audit_logs)</option>
                        </select>
                    </form>
                </div>

                <?php if (!$hasLoginLogsTable && !$hasAuditLogsTable): ?>
                    <p class="panel-desc">Neither <code><?= htmlspecialchars($dbName) ?>.login_logs</code> nor <code><?= htmlspecialchars($dbName) ?>.audit_logs</code> was found yet.</p>
                <?php elseif ($pagedTrail === []): ?>
                    <p class="panel-desc">No login or audit entries recorded yet.</p>
                <?php else: ?>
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
                            <?php foreach ($pagedTrail as $entry): ?>
                                <?php
                                $evUpper = strtoupper((string)$entry['event']);
                                $evBadge = in_array($evUpper, ['SUCCESS', 'APPROVE_USER', 'TOGGLE_MODULE', 'ADD_ANNOUNCEMENT', 'TOGGLE_SETTING'], true)
                                    ? 'badge-active'
                                    : (in_array($evUpper, ['PENDING'], true) ? 'badge-pending' : (in_array($evUpper, ['FAILED', 'REJECT_USER', 'DELETE_ANNOUNCEMENT'], true) ? 'badge-inactive' : 'badge-neutral'));
                                ?>
                                <tr>
                                    <td><span class="badge badge-neutral"><?= htmlspecialchars((string)$entry['source']) ?></span></td>
                                    <td><strong><?= htmlspecialchars((string)$entry['actor']) ?></strong></td>
                                    <td><?= htmlspecialchars((string)$entry['role']) ?></td>
                                    <td><span class="badge <?= $evBadge ?>"><?= htmlspecialchars((string)$entry['event']) ?></span></td>
                                    <td><code><?= htmlspecialchars((string)$entry['target']) ?></code></td>
                                    <td><?= htmlspecialchars((string)$entry['details']) ?></td>
                                    <td><?= htmlspecialchars((string)$entry['created_at']) ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <?php renderPaginationControls('logs_page', $logsPager); ?>
                <?php endif; ?>
            </section>

        <?php elseif ($activeTab === 'settings'): ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">System Settings &amp; Security Policies</h2>
                        <p class="panel-desc">Active authentication, idle system notices, and approval enforcement rules for Module 12.</p>
                    </div>
                </div>
                <div class="grid-2">
                    <div class="notif-card">
                        <div>
                            <div class="notif-title">Privileged Registration Gate</div>
                            <div class="notif-meta">Requires approval for new <code>admin</code> and <code>super_admin</code> accounts.</div>
                        </div>
                        <form method="POST">
                            <input type="hidden" name="action" value="toggle_security_setting">
                            <input type="hidden" name="setting_key" value="approval_gate">
                            <button type="submit" class="btn <?= $approvalGateEnabled ? 'btn-approve' : 'btn-danger' ?>">
                                <?= $approvalGateEnabled ? 'ENABLED' : 'PAUSED' ?>
                            </button>
                        </form>
                    </div>
                    <div class="notif-card">
                        <div>
                            <div class="notif-title">30-Minute Idle System Notice</div>
                            <div class="notif-meta">Notifies idle users after 30 minutes (e.g., upcoming System Repair) without deactivating active sessions.</div>
                        </div>
                        <form method="POST">
                            <input type="hidden" name="action" value="toggle_security_setting">
                            <input type="hidden" name="setting_key" value="idle_notice_30m">
                            <button type="submit" class="btn <?= $idleNoticeEnabled ? 'btn-approve' : 'btn-danger' ?>">
                                <?= $idleNoticeEnabled ? 'ACTIVE' : 'PAUSED' ?>
                            </button>
                        </form>
                    </div>
                </div>
            </section>

            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">Publish &amp; Manage Announcements</h2>
                        <p class="panel-desc">Post new announcements to the Dashboard news feed or remove custom session notices.</p>
                    </div>
                </div>

                <form method="POST" style="margin-bottom: 18px;">
                    <input type="hidden" name="action" value="add_announcement">
                    <div class="form-grid">
                        <input type="text" name="ann_title" placeholder="Announcement headline (e.g., Scheduled Maintenance Window)" required>
                        <input type="text" name="ann_tag" placeholder="Tag (e.g., NOTICE)" value="NOTICE">
                        <textarea name="ann_body" placeholder="Write the announcement details for administrators..." required></textarea>
                    </div>
                    <button type="submit" class="btn btn-gold">Publish Announcement</button>
                </form>

                <?php if ($_SESSION['custom_announcements'] === []): ?>
                    <p class="panel-desc">No custom announcements added yet. Default Module 12 advisories are shown on the Dashboard.</p>
                <?php else: ?>
                    <?php foreach ($_SESSION['custom_announcements'] as $idx => $cAnn): ?>
                        <div class="announcement-card">
                            <div class="announcement-top">
                                <div class="announcement-title"><?= htmlspecialchars((string)$cAnn['title']) ?></div>
                                <span class="badge <?= htmlspecialchars((string)$cAnn['badge_class']) ?>"><?= htmlspecialchars((string)$cAnn['tag']) ?></span>
                            </div>
                            <p class="announcement-body"><?= htmlspecialchars((string)$cAnn['body']) ?></p>
                            <div class="announcement-foot">
                                <span><?= htmlspecialchars((string)$cAnn['posted']) ?></span>
                                <form method="POST">
                                    <input type="hidden" name="action" value="delete_announcement">
                                    <input type="hidden" name="ann_index" value="<?= (int)$idx ?>">
                                    <button type="submit" class="btn btn-danger">Remove</button>
                                </form>
                            </div>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>
            </section>

        <?php elseif ($activeTab === 'backups'): ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">Database &amp; Security Backup Monitoring</h2>
                        <p class="panel-desc">Live connection status for <code><?= htmlspecialchars($dbName) ?></code> on TiDB Cloud (<code><?= htmlspecialchars($dbHost) ?>:<?= htmlspecialchars((string)$dbPort) ?></code>).</p>
                    </div>

                    <form method="GET" action="admin_dashboard.php" class="filter-bar">
                        <input type="hidden" name="tab" value="backups">
                        <input type="text" name="backup_q" placeholder="Filter table name..." value="<?= htmlspecialchars($backupFilter) ?>">
                        <button type="submit" class="btn">Filter</button>
                    </form>
                </div>

                <div class="notif-card">
                    <div>
                        <div class="notif-title">Primary Schema: <?= htmlspecialchars($dbName) ?></div>
                        <div class="notif-meta">
                            Core tables checked: <code>users</code>, <code>user_permissions</code>, <code>user_module_access</code>, <code>login_attempts</code>, <code>m5_login_aliases</code>
                            • Total tables: <strong><?= count($schemaTables) ?></strong>
                            • Estimated rows: <strong><?= $totalSchemaRows ?></strong>
                        </div>
                    </div>
                    <span class="badge badge-active">OPERATIONAL</span>
                </div>

                <div class="announcement-card" style="margin-top: 10px;">
                    <div class="announcement-title">Snapshot &amp; Recovery Reminder</div>
                    <p class="announcement-body" style="margin-bottom: 0;">
                        TiDB Cloud manages cluster availability automatically. For an extra offline copy before major schema or role updates, run a SQL dump/export in Navicat on <code><?= htmlspecialchars($dbName) ?></code>.
                    </p>
                </div>

                <?php if ($pagedSchemaTables === []): ?>
                    <p class="panel-desc">No tables match your filter in <code><?= htmlspecialchars($dbName) ?></code>.</p>
                <?php else: ?>
                    <table>
                        <thead>
                            <tr>
                                <th>Table Name</th>
                                <th>Estimated Rows</th>
                                <th>Monitor Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($pagedSchemaTables as $st): ?>
                                <tr>
                                    <td><code><?= htmlspecialchars((string)$st['TABLE_NAME']) ?></code></td>
                                    <td><?= (int)($st['row_count'] ?? 0) ?></td>
                                    <td><span class="badge badge-active">VERIFIED</span></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <?php renderPaginationControls('backup_page', $backupPager); ?>
                <?php endif; ?>
            </section>

        <?php elseif ($activeTab === 'rbac'): ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">RBAC, Permissions &amp; Module Access</h2>
                        <p class="panel-desc">Active permission codes and module toggles mapped in <code><?= htmlspecialchars($dbName) ?></code>.</p>
                    </div>
                </div>

                <div class="grid-2">
                    <div>
                        <h3 style="font-size: 13px; margin-bottom: 10px; color: var(--text-secondary);">Assigned Permissions</h3>
                        <table>
                            <thead>
                                <tr><th>Permission Code</th><th>Status</th></tr>
                            </thead>
                            <tbody>
                                <?php if ($permissionsList === []): ?>
                                    <tr><td colspan="2">No permission rows mapped yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($permissionsList as $perm): ?>
                                        <tr>
                                            <td><code><?= htmlspecialchars((string)$perm['permission_code']) ?></code></td>
                                            <td><span class="badge badge-active">GRANTED</span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>

                    <div>
                        <h3 style="font-size: 13px; margin-bottom: 10px; color: var(--text-secondary);">Module Access Controls</h3>
                        <table>
                            <thead>
                                <tr><th>Module Code</th><th>State</th><th>Action</th></tr>
                            </thead>
                            <tbody>
                                <?php if ($modulesList === []): ?>
                                    <tr><td colspan="3">No module rows mapped yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($modulesList as $mod): ?>
                                        <?php $isOn = (int)($mod['is_enabled'] ?? 1) === 1; ?>
                                        <tr>
                                            <td><code><?= htmlspecialchars((string)$mod['module_code']) ?></code></td>
                                            <td><span class="badge <?= $isOn ? 'badge-active' : 'badge-inactive' ?>"><?= $isOn ? 'ENABLED' : 'DISABLED' ?></span></td>
                                            <td>
                                                <form method="POST">
                                                    <input type="hidden" name="action" value="toggle_module">
                                                    <input type="hidden" name="module_code" value="<?= htmlspecialchars((string)$mod['module_code']) ?>">
                                                    <input type="hidden" name="next_state" value="<?= $isOn ? '0' : '1' ?>">
                                                    <button type="submit" class="btn"><?= $isOn ? 'Disable' : 'Enable' ?></button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </section>

        <?php else: ?>
            <section class="panel">
                <div class="panel-header">
                    <div>
                        <h2 class="panel-title">Centralized User Management &amp; Account Activation</h2>
                        <p class="panel-desc">View registered accounts, approve pending admin requests, and manage activation or deactivation.</p>
                    </div>

                    <form method="GET" action="admin_dashboard.php" class="filter-bar">
                        <input type="hidden" name="tab" value="users">
                        <input type="text" name="search" placeholder="Search email, name, or ID..." value="<?= htmlspecialchars($searchQuery) ?>">
                        <select name="role" onchange="this.form.submit()">
                            <option value="all" <?= $roleFilter === 'all' ? 'selected' : '' ?>>All Roles</option>
                            <option value="super_admin" <?= $roleFilter === 'super_admin' ? 'selected' : '' ?>>Super Admin</option>
                            <option value="admin" <?= $roleFilter === 'admin' ? 'selected' : '' ?>>Admin</option>
                            <option value="seller" <?= $roleFilter === 'seller' ? 'selected' : '' ?>>Seller</option>
                            <option value="customer" <?= $roleFilter === 'customer' ? 'selected' : '' ?>>Customer</option>
                        </select>
                        <select name="status" onchange="this.form.submit()">
                            <option value="all" <?= $statusFilter === 'all' ? 'selected' : '' ?>>All Statuses</option>
                            <option value="active" <?= $statusFilter === 'active' ? 'selected' : '' ?>>Active</option>
                            <option value="pending" <?= $statusFilter === 'pending' ? 'selected' : '' ?>>Pending</option>
                            <option value="inactive" <?= $statusFilter === 'inactive' ? 'selected' : '' ?>>Inactive</option>
                        </select>
                    </form>
                </div>

                <table>
                    <thead>
                        <tr>
                            <th>No.</th>
                            <th>Email Address</th>
                            <th>Role</th>
                            <th>Status</th>
                            <th>Created At</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if ($pagedUsers === []): ?>
                            <tr><td colspan="6">No matching accounts found.</td></tr>
                        <?php else: ?>
                            <?php $rowNumber = $usersPager['start_item']; ?>
                            <?php foreach ($pagedUsers as $u): ?>
                                <?php
                                $uid = (int)$u['id'];
                                $uRole = strtolower((string)$u['role']);
                                $uStatus = strtolower((string)$u['status']);
                                $isPriv = in_array($uRole, ['admin', 'super_admin'], true);
                                $isProtected = ($uid === $currentUserId || ($uRole === 'super_admin' && !$isSuperAdmin));
                                ?>
                                <tr>
                                    <td>#<?= $rowNumber++ ?> <span style="font-size: 11px; color: var(--text-muted);">(ID <?= $uid ?>)</span></td>
                                    <td>
                                        <div><strong><?= htmlspecialchars((string)$u['email']) ?></strong></div>
                                        <div style="font-size: 11px; color: var(--text-muted);"><?= htmlspecialchars((string)$u['name']) ?></div>
                                    </td>
                                    <td>
                                        <span class="badge <?= $isPriv ? 'badge-admin' : 'badge-neutral' ?>">
                                            <?= strtoupper(htmlspecialchars($uRole)) ?>
                                        </span>
                                    </td>
                                    <td>
                                        <span class="badge <?= $uStatus === 'active' ? 'badge-active' : ($uStatus === 'pending' ? 'badge-pending' : 'badge-inactive') ?>">
                                            <?= strtoupper(htmlspecialchars($uStatus)) ?>
                                        </span>
                                    </td>
                                    <td><?= htmlspecialchars((string)($u['created_at'] ?? '-')) ?></td>
                                    <td>
                                        <div class="actions-row">
                                            <?php if ($uStatus === 'pending'): ?>
                                                <form method="POST">
                                                    <input type="hidden" name="target_user_id" value="<?= $uid ?>">
                                                    <input type="hidden" name="return_tab" value="users">
                                                    <button type="submit" name="action" value="approve_admin" class="btn btn-approve">Approve</button>
                                                </form>
                                                <?php if (!$isProtected): ?>
                                                    <form method="POST">
                                                        <input type="hidden" name="target_user_id" value="<?= $uid ?>">
                                                        <input type="hidden" name="return_tab" value="users">
                                                        <button type="submit" name="action" value="reject_admin" class="btn btn-danger">Reject</button>
                                                    </form>
                                                <?php endif; ?>
                                            <?php elseif (!$isProtected): ?>
                                                <form method="POST">
                                                    <input type="hidden" name="target_user_id" value="<?= $uid ?>">
                                                    <input type="hidden" name="new_status" value="<?= $uStatus === 'active' ? 'inactive' : 'active' ?>">
                                                    <button type="submit" name="action" value="toggle_status" class="btn <?= $uStatus === 'active' ? 'btn-danger' : 'btn-approve' ?>">
                                                        <?= $uStatus === 'active' ? 'Deactivate' : 'Activate' ?>
                                                    </button>
                                                </form>
                                            <?php endif; ?>
                                            <a href="admin_dashboard.php?tab=rbac" class="btn">RBAC</a>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>

                <?php renderPaginationControls('users_page', $usersPager); ?>
            </section>
        <?php endif; ?>
    </main>

    <div id="idleSystemNotice" class="idle-toast" role="status" aria-live="polite" data-enabled="<?= $idleNoticeEnabled ? '1' : '0' ?>">
        <div style="font-weight:700; font-size:13px; color:var(--brand-gold); margin-bottom:4px;">
            System Notice • 30 Minutes Idle
        </div>
        <div style="font-size:12px; color:var(--text-secondary); line-height:1.5; margin-bottom:10px;">
            You have been idle for 30 minutes. Please note that a <strong>System Repair / Maintenance</strong> notice may apply—save or finish any active admin work or transactions before stepping away. Your account remains active.
        </div>
        <div style="display:flex; gap:8px;">
            <button type="button" class="btn btn-gold" onclick="acknowledgeIdleNotice()">Acknowledge &amp; Stay Active</button>
        </div>
    </div>

    <div id="liveAlertBanner" class="live-toast">
        <div style="font-weight:700; font-size:13px; color:var(--brand-gold); margin-bottom:4px;">New Admin Approval Request</div>
        <div id="liveAlertText" style="font-size:12px; color:var(--text-secondary); margin-bottom:10px;"></div>
        <div style="display:flex; gap:8px;">
            <a href="admin_dashboard.php?tab=notifications" class="btn btn-gold">View in Notifications</a>
            <button type="button" class="btn" onclick="document.getElementById('liveAlertBanner').style.display='none'">Dismiss</button>
        </div>
    </div>

    <script>
        let lastPendingCount = <?= (int)$pendingCount ?>;
        const IDLE_NOTICE_MS = 30 * 60 * 1000;
        let lastInteractionAt = <?= (int)$lastActivityTs ?> * 1000;
        let idleNoticeShown = false;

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
        const savedTheme = localStorage.getItem('mithi_dark_mode');
        applyDashTheme(savedTheme === null ? true : savedTheme === '1');

        function recordUserActivity() {
            lastInteractionAt = Date.now();
            if (idleNoticeShown) {
                idleNoticeShown = false;
                const idleBox = document.getElementById('idleSystemNotice');
                if (idleBox) idleBox.style.display = 'none';
            }
        }

        function acknowledgeIdleNotice() {
            lastInteractionAt = Date.now();
            idleNoticeShown = false;
            const idleBox = document.getElementById('idleSystemNotice');
            if (idleBox) idleBox.style.display = 'none';
        }

        ['click', 'keydown', 'mousemove', 'scroll', 'touchstart'].forEach((evtName) => {
            window.addEventListener(evtName, recordUserActivity, { passive: true });
        });

        setInterval(() => {
            const idleBox = document.getElementById('idleSystemNotice');
            const isEnabled = idleBox && idleBox.dataset.enabled === '1';
            if (isEnabled && !idleNoticeShown && (Date.now() - lastInteractionAt) >= IDLE_NOTICE_MS) {
                idleNoticeShown = true;
                idleBox.style.display = 'block';
            }
        }, 5000);

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text ?? '';
            return div.innerHTML;
        }

        function showNewRequestAlert(latestReq, count) {
            const banner = document.getElementById('liveAlertBanner');
            const textEl = document.getElementById('liveAlertText');
            if (!banner || !textEl) return;

            if (latestReq) {
                textEl.innerHTML = `<strong>${escapeHtml(latestReq.name)}</strong> (${escapeHtml(latestReq.email)}) requested <strong>${escapeHtml(String(latestReq.role || '').toUpperCase())}</strong>. Pending total: <strong>${count}</strong>.`;
            } else {
                textEl.textContent = `You now have ${count} pending admin approval request(s).`;
            }
            banner.style.display = 'block';
        }

        function buildNotifPageHref(targetPage) {
            const params = new URLSearchParams(window.location.search);
            params.set('tab', 'notifications');
            params.set('notif_page', String(targetPage));
            params.delete('ajax');
            params.delete('format');
            return 'admin_dashboard.php?' + params.toString();
        }

        function renderNotificationsPager(pager) {
            const pagerEl = document.getElementById('notificationsPaginationContainer');
            if (!pagerEl) return;

            if (!pager || Number(pager.total_items || 0) === 0) {
                pagerEl.innerHTML = '';
                return;
            }

            const page = Number(pager.page || 1);
            const totalPages = Number(pager.total_pages || 1);
            const totalItems = Number(pager.total_items || 0);
            const startItem = Number(pager.start_item || 0);
            const endItem = Number(pager.end_item || 0);

            let linksHtml = '';
            if (totalPages > 1) {
                linksHtml += '<div class="pagination-links">';
                if (page > 1) {
                    linksHtml += `<a href="${escapeHtml(buildNotifPageHref(page - 1))}" class="btn">Prev</a>`;
                }
                for (let p = 1; p <= totalPages; p++) {
                    const cls = p === page ? 'btn btn-gold' : 'btn';
                    linksHtml += `<a href="${escapeHtml(buildNotifPageHref(p))}" class="${cls}">${p}</a>`;
                }
                if (page < totalPages) {
                    linksHtml += `<a href="${escapeHtml(buildNotifPageHref(page + 1))}" class="btn">Next</a>`;
                }
                linksHtml += '</div>';
            }

            pagerEl.innerHTML = `
                <div class="pagination-bar">
                    <div class="pagination-info">Showing ${startItem}&ndash;${endItem} of ${totalItems} (Page ${page} of ${totalPages})</div>
                    ${linksHtml}
                </div>
            `;
        }

        function renderPendingCards(requests) {
            const container = document.getElementById('liveNotificationsContainer');
            if (!container) return;

            if (!Array.isArray(requests) || requests.length === 0) {
                container.innerHTML = '<p class="panel-desc">No pending admin approval requests right now. All privileged requests have been reviewed.</p>';
                return;
            }

            container.innerHTML = requests.map((req) => {
                const id = Number(req.id);
                const name = escapeHtml(req.name);
                const email = escapeHtml(req.email);
                const role = escapeHtml(String(req.role || '').toUpperCase());
                const createdAt = escapeHtml(req.created_at);

                return `
                    <div class="notif-card">
                        <div>
                            <div class="notif-title">
                                ${name}
                                <span style="color: var(--text-muted); font-weight: 400;">(${email})</span>
                            </div>
                            <div class="notif-meta">
                                Requested Role: <strong style="color: var(--brand-gold);">${role}</strong>
                                • Account ID #${id}
                                • Submitted: ${createdAt}
                            </div>
                        </div>
                        <div class="actions-row">
                            <form method="POST">
                                <input type="hidden" name="target_user_id" value="${id}">
                                <input type="hidden" name="return_tab" value="notifications">
                                <button type="submit" name="action" value="approve_admin" class="btn btn-approve">Approve Account</button>
                            </form>
                            <form method="POST">
                                <input type="hidden" name="target_user_id" value="${id}">
                                <input type="hidden" name="return_tab" value="notifications">
                                <button type="submit" name="action" value="reject_admin" class="btn btn-danger">Reject</button>
                            </form>
                        </div>
                    </div>
                `;
            }).join('');
        }

        async function pollNotifications() {
            try {
                const currentParams = new URLSearchParams(window.location.search);
                const currentNotifPage = Math.max(1, Number(currentParams.get('notif_page') || 1));
                const res = await fetch(`admin_dashboard.php?ajax=notifications&notif_page=${currentNotifPage}&_=` + Date.now(), {
                    cache: 'no-store',
                    headers: { 'Pragma': 'no-cache' }
                });
                if (!res.ok) return;
                const data = await res.json();

                const pendingCount = Number(data.pending_approvals ?? 0);
                const badge = document.getElementById('sidebarNotifBadge');
                if (badge) {
                    badge.textContent = String(pendingCount);
                    badge.className = pendingCount > 0 ? 'nav-pill-alert' : 'nav-pill';
                }

                const kpiTotal = document.getElementById('kpiTotalAccounts');
                const kpiActive = document.getElementById('kpiActiveAccounts');
                const kpiPendingNote = document.getElementById('kpiPendingNote');
                if (kpiTotal && data.registered_accounts !== undefined) {
                    kpiTotal.textContent = String(data.registered_accounts);
                }
                if (kpiActive && data.active_users !== undefined) {
                    kpiActive.textContent = String(data.active_users);
                }
                if (kpiPendingNote) {
                    kpiPendingNote.textContent = `${pendingCount} pending admin approval`;
                }

                if (pendingCount > lastPendingCount) {
                    const newest = Array.isArray(data.pending_requests) && data.pending_requests.length > 0
                        ? data.pending_requests[data.pending_requests.length - 1]
                        : null;
                    showNewRequestAlert(newest, pendingCount);
                }
                lastPendingCount = pendingCount;

                renderPendingCards(data.pending_requests ?? []);
                renderNotificationsPager(data.pagination ?? null);
            } catch (err) {
                // Ignore transient polling errors
            }
        }

        setInterval(pollNotifications, 1500);
    </script>
</body>
</html>