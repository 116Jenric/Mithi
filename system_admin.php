<?php
declare(strict_types=1);

namespace App\SystemAdmin;

use DateTimeImmutable;
use PDO;
use RuntimeException;
use Throwable;

final class AdminSecurityException extends RuntimeException
{
    public function __construct(
        public readonly int $httpStatus,
        string $message
    ) {
        parent::__construct($message);
    }
}

interface AdminOperationInterface
{
    public function execute(int $actorUserId, array $payload = []): array;
}

abstract class AdminActionHandler implements AdminOperationInterface
{
    private const ROLE_SUPER_ADMIN = 'SUPER_ADMIN';
    private const ROLE_SYSTEM_ADMIN = 'SYSTEM_ADMIN';
    private const ROLE_ADMIN = 'ADMIN';

    public function __construct(private PDO $db)
    {
    }

    protected function db(): PDO
    {
        return $this->db;
    }

    protected function authorize(
        int $actorUserId,
        string $minimumRole,
        string $permissionCode,
        string $moduleCode
    ): array {
        $stmt = $this->db->prepare("
            SELECT id, email, role, status
            FROM USERS
            WHERE id = :id
            LIMIT 1
        ");
        $stmt->execute(['id' => $actorUserId]);
        $actor = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($actor === false) {
            throw new AdminSecurityException(401, 'Administrator account not found.');
        }

        $status = strtoupper(trim((string) ($actor['status'] ?? '')));
        if ($status !== 'ACTIVE') {
            throw new AdminSecurityException(403, 'Administrator account is not active.');
        }

        $role = strtoupper(trim((string) ($actor['role'] ?? '')));
        if (!in_array($role, [self::ROLE_SUPER_ADMIN, self::ROLE_SYSTEM_ADMIN, self::ROLE_ADMIN], true)) {
            throw new AdminSecurityException(403, 'Administrator access required.');
        }

        if (strtoupper($minimumRole) === self::ROLE_SUPER_ADMIN && $role !== self::ROLE_SUPER_ADMIN) {
            throw new AdminSecurityException(403, 'Super administrator privilege required.');
        }

        if ($role !== self::ROLE_SUPER_ADMIN) {
            if (!$this->hasModuleAccess($actorUserId, $moduleCode) || !$this->hasPermission($actorUserId, $permissionCode)) {
                throw new AdminSecurityException(403, 'Missing required permission or module access.');
            }
        }

        $actor['role'] = $role;
        return $actor;
    }

    private function hasModuleAccess(int $userId, string $moduleCode): bool
    {
        $stmt = $this->db->prepare("
            SELECT 1
            FROM USER_MODULE_ACCESS
            WHERE id = :id
              AND UPPER(module_code) = :module_code
              AND is_enabled = 1
            LIMIT 1
        ");
        $stmt->execute([
            'id' => $userId,
            'module_code' => strtoupper($moduleCode),
        ]);

        return $stmt->fetchColumn() !== false;
    }

    private function hasPermission(int $userId, string $permissionCode): bool
    {
        $stmt = $this->db->prepare("
            SELECT 1
            FROM USER_PERMISSIONS
            WHERE id = :id
              AND UPPER(permission_code) = :permission_code
            LIMIT 1
        ");
        $stmt->execute([
            'id' => $userId,
            'permission_code' => strtoupper($permissionCode),
        ]);

        return $stmt->fetchColumn() !== false;
    }

    protected function recordAuditLog(
        int $actorUserId,
        string $actionType,
        string $targetType,
        string|int $targetId,
        array $metadata = []
    ): void {
        $stmt = $this->db->prepare("
            INSERT INTO AUDIT_TRAIL_LOGS
                (actor_id, action_Type, target_Type, target_ID, metadata_Json, created_At)
            VALUES
                (:actor_id, :action_type, :target_type, :target_id, :metadata_json, NOW())
        ");
        $stmt->execute([
            'actor_id' => $actorUserId,
            'action_type' => strtoupper($actionType),
            'target_type' => strtoupper($targetType),
            'target_id' => (string) $targetId,
            'metadata_json' => json_encode($metadata, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
        ]);
    }

    protected function runInTransaction(callable $callback): mixed
    {
        $this->db->beginTransaction();
        try {
            $result = $callback();
            $this->db->commit();
            return $result;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }
}

final class CentralizedUserManagementHandler extends AdminActionHandler
{
    public function execute(int $actorUserId, array $payload = []): array
    {
        $this->authorize($actorUserId, 'SYSTEM_ADMIN', 'USER_MANAGE', 'ADMIN_USERS');

        $roleFilter = isset($payload['role']) && is_string($payload['role']) && $payload['role'] !== ''
            ? strtoupper(trim($payload['role']))
            : null;
        $statusFilter = isset($payload['status']) && is_string($payload['status']) && $payload['status'] !== ''
            ? strtoupper(trim($payload['status']))
            : null;

        $sql = "
            SELECT id, email, role, status, created_at
            FROM USERS
            WHERE 1 = 1
        ";
        $params = [];

        if ($roleFilter !== null) {
            $sql .= " AND UPPER(role) = :role";
            $params['role'] = $roleFilter;
        }
        if ($statusFilter !== null) {
            $sql .= " AND UPPER(status) = :status";
            $params['status'] = $statusFilter;
        }
        $sql .= " ORDER BY id DESC";

        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);

        return [
            'users' => $stmt->fetchAll(PDO::FETCH_ASSOC),
        ];
    }
}

final class AccountStatusHandler extends AdminActionHandler
{
    private const ALLOWED_STATUSES = ['ACTIVE', 'SUSPENDED', 'DEACTIVATED'];

    public function execute(int $actorUserId, array $payload = []): array
    {
        $this->authorize($actorUserId, 'SYSTEM_ADMIN', 'ACCOUNT_STATUS', 'ADMIN_USERS');

        $targetUserId = filter_var($payload['target_id'] ?? null, FILTER_VALIDATE_INT);
        $newStatus = strtoupper(trim((string) ($payload['status'] ?? '')));

        if ($targetUserId === false || $targetUserId <= 0) {
            throw new AdminSecurityException(422, 'A valid target_id is required.');
        }
        if (!in_array($newStatus, self::ALLOWED_STATUSES, true)) {
            throw new AdminSecurityException(422, 'Invalid account status.');
        }

        return $this->runInTransaction(function () use ($actorUserId, $targetUserId, $newStatus): array {
            $stmt = $this->db()->prepare("
                UPDATE USERS
                SET status = :status
                WHERE id = :id
            ");
            $stmt->execute([
                'status' => ucfirst(strtolower($newStatus)),
                'id' => $targetUserId,
            ]);

            if ($stmt->rowCount() === 0) {
                throw new AdminSecurityException(404, 'Target user account not found.');
            }

            if ($newStatus !== 'ACTIVE') {
                $revoke = $this->db()->prepare("
                    DELETE FROM USER_SESSIONS
                    WHERE id = :id
                ");
                $revoke->execute(['id' => $targetUserId]);
            }

            $this->recordAuditLog($actorUserId, 'ACCOUNT_STATUS_UPDATED', 'USER', $targetUserId, [
                'new_status' => $newStatus,
            ]);

            return [
                'id' => $targetUserId,
                'status' => $newStatus,
                'message' => "Account status updated to {$newStatus}.",
            ];
        });
    }
}

final class RbacAndModuleAccessHandler extends AdminActionHandler
{
    private const ALLOWED_ROLES = ['USER', 'SELLER', 'SYSTEM_ADMIN', 'SUPER_ADMIN', 'ADMIN'];

    public function execute(int $actorUserId, array $payload = []): array
    {
        $this->authorize($actorUserId, 'SUPER_ADMIN', 'RBAC_MANAGE', 'ADMIN_RBAC');

        $targetUserId = filter_var($payload['target_id'] ?? null, FILTER_VALIDATE_INT);
        $role = strtoupper(trim((string) ($payload['role'] ?? '')));
        $permissions = $payload['permissions'] ?? [];
        $modules = $payload['modules'] ?? [];

        if ($targetUserId === false || $targetUserId <= 0) {
            throw new AdminSecurityException(422, 'A valid target_id is required.');
        }
        if (!in_array($role, self::ALLOWED_ROLES, true)) {
            throw new AdminSecurityException(422, 'Invalid role assignment.');
        }
        if (!is_array($permissions) || !is_array($modules)) {
            throw new AdminSecurityException(422, 'Permissions and modules must be arrays.');
        }

        return $this->runInTransaction(function () use ($actorUserId, $targetUserId, $role, $permissions, $modules): array {
            $updateRole = $this->db()->prepare("
                UPDATE USERS
                SET role = :role
                WHERE id = :id
            ");
            $updateRole->execute([
                'role' => $role,
                'id' => $targetUserId,
            ]);

            if ($updateRole->rowCount() === 0) {
                throw new AdminSecurityException(404, 'Target user not found.');
            }

            $delPerms = $this->db()->prepare("DELETE FROM USER_PERMISSIONS WHERE id = :id");
            $delPerms->execute(['id' => $targetUserId]);

            $insPerm = $this->db()->prepare("
                INSERT INTO USER_PERMISSIONS (id, permission_code)
                VALUES (:id, :permission_code)
            ");
            $cleanPermissions = [];
            foreach ($permissions as $perm) {
                if (is_string($perm) && trim($perm) !== '') {
                    $code = strtoupper(trim($perm));
                    $insPerm->execute(['id' => $targetUserId, 'permission_code' => $code]);
                    $cleanPermissions[] = $code;
                }
            }

            $delModules = $this->db()->prepare("DELETE FROM USER_MODULE_ACCESS WHERE id = :id");
            $delModules->execute(['id' => $targetUserId]);

            $insModule = $this->db()->prepare("
                INSERT INTO USER_MODULE_ACCESS (id, module_code, is_enabled)
                VALUES (:id, :module_code, 1)
            ");
            $cleanModules = [];
            foreach ($modules as $mod) {
                if (is_string($mod) && trim($mod) !== '') {
                    $code = strtoupper(trim($mod));
                    $insModule->execute(['id' => $targetUserId, 'module_code' => $code]);
                    $cleanModules[] = $code;
                }
            }

            $this->recordAuditLog($actorUserId, 'RBAC_UPDATED', 'USER', $targetUserId, [
                'role' => $role,
                'permissions' => $cleanPermissions,
                'modules' => $cleanModules,
            ]);

            return [
                'id' => $targetUserId,
                'role' => $role,
                'permissions' => $cleanPermissions,
                'modules' => $cleanModules,
            ];
        });
    }
}

final class SecurityAndOperationsHandler extends AdminActionHandler
{
    public function execute(int $actorUserId, array $payload = []): array
    {
        $operation = strtoupper(trim((string) ($payload['operation'] ?? '')));

        return match ($operation) {
            'LOGIN_ACTIVITY' => $this->loginActivity($actorUserId),
            'AUDIT_TRAIL' => $this->auditTrail($actorUserId),
            'UPDATE_CONFIG' => $this->updateSystemConfig($actorUserId, $payload),
            'PUBLISH_ANNOUNCEMENT' => $this->publishAnnouncement($actorUserId, $payload),
            'BACKUP_STATUS' => $this->backupStatus($actorUserId),
            default => throw new AdminSecurityException(422, 'Unsupported security/operations action.'),
        };
    }

    private function loginActivity(int $actorUserId): array
    {
        $this->authorize($actorUserId, 'SYSTEM_ADMIN', 'LOGIN_MONITOR', 'ADMIN_SECURITY');
        $stmt = $this->db()->query("
            SELECT log_ID, id, ip_Address, is_Success, attempted_At
            FROM LOGIN_ACTIVITY_LOGS
            ORDER BY attempted_At DESC
            LIMIT 100
        ");

        return ['login_activity' => $stmt->fetchAll(PDO::FETCH_ASSOC)];
    }

    private function auditTrail(int $actorUserId): array
    {
        $this->authorize($actorUserId, 'SYSTEM_ADMIN', 'AUDIT_VIEW', 'ADMIN_AUDIT');
        $stmt = $this->db()->query("
            SELECT log_ID, actor_id, action_Type, target_Type, target_ID, metadata_Json, created_At
            FROM AUDIT_TRAIL_LOGS
            ORDER BY created_At DESC
            LIMIT 100
        ");

        return ['audit_trail' => $stmt->fetchAll(PDO::FETCH_ASSOC)];
    }

    private function updateSystemConfig(int $actorUserId, array $payload): array
    {
        $this->authorize($actorUserId, 'SUPER_ADMIN', 'SYSTEM_CONFIG', 'ADMIN_CONFIG');
        $key = trim((string) ($payload['config_key'] ?? ''));
        $value = (string) ($payload['config_value'] ?? '');

        if ($key === '') {
            throw new AdminSecurityException(422, 'config_key is required.');
        }

        return $this->runInTransaction(function () use ($actorUserId, $key, $value): array {
            $stmt = $this->db()->prepare("
                INSERT INTO SYSTEM_CONFIGURATIONS (config_Key, config_Value, updated_By, updated_At)
                VALUES (:key, :value, :actor_id, NOW())
                ON DUPLICATE KEY UPDATE
                    config_Value = VALUES(config_Value),
                    updated_By = VALUES(updated_By),
                    updated_At = NOW()
            ");
            $stmt->execute([
                'key' => $key,
                'value' => $value,
                'actor_id' => $actorUserId,
            ]);

            $this->recordAuditLog($actorUserId, 'SYSTEM_CONFIG_UPDATED', 'CONFIG', $key, [
                'config_value' => $value,
            ]);

            return ['config_key' => $key, 'config_value' => $value];
        });
    }

    private function publishAnnouncement(int $actorUserId, array $payload): array
    {
        $this->authorize($actorUserId, 'SYSTEM_ADMIN', 'ANNOUNCEMENT_MANAGE', 'ADMIN_ANNOUNCEMENTS');
        $title = trim((string) ($payload['title'] ?? ''));
        $message = trim((string) ($payload['message'] ?? ''));
        $audience = strtoupper(trim((string) ($payload['audience'] ?? 'ALL')));

        if ($title === '' || $message === '') {
            throw new AdminSecurityException(422, 'Announcement title and message are required.');
        }

        return $this->runInTransaction(function () use ($actorUserId, $title, $message, $audience): array {
            $stmt = $this->db()->prepare("
                INSERT INTO SYSTEM_ANNOUNCEMENTS
                    (title, message_Body, target_Audience, created_By, published_At)
                VALUES
                    (:title, :message_body, :audience, :actor_id, NOW())
            ");
            $stmt->execute([
                'title' => $title,
                'message_body' => $message,
                'audience' => $audience,
                'actor_id' => $actorUserId,
            ]);

            $announcementId = (int) $this->db()->lastInsertId();
            $this->recordAuditLog($actorUserId, 'ANNOUNCEMENT_PUBLISHED', 'ANNOUNCEMENT', $announcementId, [
                'title' => $title,
                'audience' => $audience,
            ]);

            return [
                'announcement_id' => $announcementId,
                'title' => $title,
                'audience' => $audience,
                'published_at' => (new DateTimeImmutable())->format(DATE_ATOM),
            ];
        });
    }

    private function backupStatus(int $actorUserId): array
    {
        $this->authorize($actorUserId, 'SYSTEM_ADMIN', 'BACKUP_MONITOR', 'ADMIN_BACKUPS');
        $stmt = $this->db()->query("
            SELECT backup_ID, backup_Type, status_Label, file_Size_MB, started_At, completed_At
            FROM SYSTEM_BACKUPS
            ORDER BY started_At DESC
            LIMIT 20
        ");

        return ['backups' => $stmt->fetchAll(PDO::FETCH_ASSOC)];
    }
}

final class SystemAdminController
{
    public function __construct(private array $handlers)
    {
    }

    public function handle(string $action, int $actorUserId, array $payload = []): array
    {
        if ($actorUserId <= 0) {
            return ['status' => 401, 'body' => ['success' => false, 'message' => 'Authentication required.']];
        }

        $key = strtolower(trim($action));
        $handler = $this->handlers[$key] ?? null;
        if ($handler === null) {
            return ['status' => 404, 'body' => ['success' => false, 'message' => 'Administration action not found.']];
        }

        try {
            $data = $handler->execute($actorUserId, $payload);
            return ['status' => 200, 'body' => ['success' => true, 'data' => $data]];
        } catch (AdminSecurityException $e) {
            return ['status' => $e->httpStatus, 'body' => ['success' => false, 'message' => $e->getMessage()]];
        } catch (Throwable $e) {
            error_log('Module 12 error: ' . $e->getMessage());
            return ['status' => 500, 'body' => ['success' => false, 'message' => 'Internal system administration error.']];
        }
    }
}