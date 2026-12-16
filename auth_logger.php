<?php
declare(strict_types=1);

function loggerGetTableCols(PDO $pdo, string $table): array
{
    try {
        $stmt = $pdo->query("SHOW COLUMNS FROM `{$table}`");
        $rows = $stmt ? $stmt->fetchAll() : [];
        return array_map(static fn(array $r): string => (string)$r['Field'], $rows);
    } catch (Throwable $e) {
        return [];
    }
}

function loggerGetClientIp(): string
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
        $cols = loggerGetTableCols($pdo, 'login_logs');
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
            $params['role'] = ($role !== null && $role !== '') ? substr(strtolower($role), 0, 32) : null;
        }
        if (in_array('status', $cols, true)) {
            $insertCols[] = 'status';
            $placeholders[] = ':status';
            $params['status'] = substr(strtolower($status), 0, 32);
        }
        if (in_array('reason', $cols, true)) {
            $insertCols[] = 'reason';
            $placeholders[] = ':reason';
            $params['reason'] = ($reason !== null && $reason !== '') ? substr($reason, 0, 120) : null;
        }
        if (in_array('ip_address', $cols, true)) {
            $insertCols[] = 'ip_address';
            $placeholders[] = ':ip_address';
            $params['ip_address'] = loggerGetClientIp();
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