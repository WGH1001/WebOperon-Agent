# -*- coding: utf-8 -*-
"""W08 / W13.4 · 两角色（USER/ADMIN）RBAC 权限矩阵、归属隔离与认证/鉴权 FastAPI 依赖。"""
from __future__ import annotations

from typing import Callable, Iterable, Literal, Optional

from fastapi import Header, HTTPException, Query, Request, WebSocket, status

from backend.auth_store import AuthenticationError, AuthStore
from backend.models import AuthenticatedUser, RoleKind, StreamChannelKind
from backend.state_store import AuditPersistenceError

PERM_TASK_CREATE = "task:create"
PERM_TASK_READ = "task:read"
PERM_TASK_CLARIFY = "task:clarify"
PERM_TASK_TAKEOVER = "task:takeover"
PERM_TASK_CANCEL = "task:cancel"
PERM_LIVE_VIEW = "live:view"
PERM_APPROVAL_READ = "approval:read"
PERM_APPROVAL_DECIDE = "approval:decide"
PERM_TENANT_MANAGE = "tenant:manage"
PERM_VAULT_MANAGE = "vault:manage"
PERM_ALLOWLIST_READ = "allowlist:read"
PERM_ALLOWLIST_CHECK = "allowlist:check"
PERM_AUDIT_READ = "audit:read"
PERM_STORAGE_RECLAIM = "audit:reclaim"
PERM_STREAM_TICKET = "stream:ticket"
PERM_SCRIPT_READ = "script:read"
PERM_SCRIPT_MANAGE = "script:manage"
PERM_MODEL_CONFIG_READ = "model_config:read"

_USER_PERMISSIONS: frozenset[str] = frozenset(
    {
        PERM_TASK_CREATE,
        PERM_TASK_READ,
        PERM_TASK_CLARIFY,
        PERM_TASK_TAKEOVER,
        PERM_TASK_CANCEL,
        PERM_LIVE_VIEW,
        PERM_APPROVAL_READ,
        PERM_APPROVAL_DECIDE,
        PERM_ALLOWLIST_READ,
        PERM_STREAM_TICKET,
        PERM_SCRIPT_READ,
        PERM_SCRIPT_MANAGE,
        PERM_AUDIT_READ,
        PERM_MODEL_CONFIG_READ,
    }
)

ROLE_PERMISSIONS: dict[RoleKind, frozenset[str]] = {
    "USER": _USER_PERMISSIONS,
    "ADMIN": _USER_PERMISSIONS
    | frozenset(
        {
            PERM_TENANT_MANAGE,
            PERM_VAULT_MANAGE,
            PERM_ALLOWLIST_CHECK,
            PERM_STORAGE_RECLAIM,
        }
    ),
}


def assert_owner_or_admin(
    user: AuthenticatedUser,
    owner_user_id: str | None,
    *,
    resource_label: str = "资源",
    resource_id: str | None = None,
) -> None:
    """强制数据归属检查：ADMIN 放行全租户，USER 仅可访问本人创建资源（无归属历史资源仅 ADMIN 可见）。

    W13.4：归属不匹配属于越权访问，与跨租户越权同级——拒绝前必须写 SECURITY_ALERT
    （reason=OWNER_ISOLATION_VIOLATION），由 ``set_owner_violation_auditor`` 注册的回调落链；
    回调抛出的异常原样上抛（审计写失败即拒绝服务，fail-closed，绝不静默放行或静默吞掉）。
    """
    if user.role == "ADMIN":
        return
    clean_owner = str(owner_user_id or "").strip()
    if clean_owner and clean_owner == user.user_id:
        return
    if _OWNER_VIOLATION_AUDITOR is not None:
        try:
            _OWNER_VIOLATION_AUDITOR(user, resource_label, clean_owner or None, str(resource_id) if resource_id else None)
        except Exception as exc:
            # 审计写失败即拒绝服务（fail-closed）：统一包装，由应用层映射为 503，绝不静默放行或静默吞掉
            raise AuditPersistenceError(f"归属越权审计入链失败，已拒绝本次访问: {exc}") from exc
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"当前账号无权访问该{resource_label}",
    )


def resolve_query_scope(
    user: AuthenticatedUser,
    scope: str | None = None,
) -> Literal["own", "all"]:
    """解析并校验查询范围参数 scope=own|all：USER 仅允许 own，ADMIN 可选 own/all。"""
    clean = str(scope or "own").strip().lower()
    if clean not in ("own", "all"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"非法 scope 参数 {scope!r}，仅允许 own 或 all",
        )
    if clean == "all" and user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="仅 ADMIN 可查看全租户数据（scope=all）",
        )
    return clean  # type: ignore[return-value]


def has_permission(role: RoleKind, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


# W13.4 归属越权审计回调：由 create_backend_app 在装配时注册（写入 append-only 审计链）
# 参数：(当前用户, 资源类别, 资源归属 user_id, 被请求的资源 ID)
OwnerViolationAuditor = Callable[[AuthenticatedUser, str, Optional[str], Optional[str]], None]
_OWNER_VIOLATION_AUDITOR: OwnerViolationAuditor | None = None


def set_owner_violation_auditor(auditor: OwnerViolationAuditor | None) -> None:
    """注册/清除归属越权审计回调（仅后端装配阶段调用，运行期只读）。"""
    global _OWNER_VIOLATION_AUDITOR
    _OWNER_VIOLATION_AUDITOR = auditor


def assert_permission(user: AuthenticatedUser, permission: str) -> None:
    if not has_permission(user.role, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"角色 {user.role} 无权执行操作 {permission}",
        )


def assert_roles(user: AuthenticatedUser, allowed_roles: Iterable[RoleKind]) -> None:
    if user.role not in set(allowed_roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"角色 {user.role} 不在允许列表 {sorted(allowed_roles)} 内",
        )


def _extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def authenticate_bearer_request(
    request: Request,
    authorization: str | None = Header(default=None),
) -> AuthenticatedUser:
    """严格要求 Authorization: Bearer <JWT> 进行鉴权。"""
    auth_store: AuthStore = request.app.state.backend_ctx.auth_store
    token = _extract_bearer(authorization)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="缺少 Bearer Token",
        )
    try:
        return auth_store.verify_access_token(token)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from None


def authenticate_stream_or_bearer(
    request: Request,
    *,
    task_id: str,
    channel: StreamChannelKind,
    authorization: str | None = Header(default=None),
    ticket: str | None = Query(default=None),
) -> AuthenticatedUser:
    """支持 Bearer Token 或短时作用域流票据 ?ticket=...（兼容 EventSource 自动重连）。"""
    auth_store: AuthStore = request.app.state.backend_ctx.auth_store
    token = _extract_bearer(authorization)
    if token:
        try:
            return auth_store.verify_access_token(token)
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from None
    if ticket:
        try:
            return auth_store.verify_stream_ticket(ticket, task_id=task_id, channel=channel)
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from None
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="缺少流票据或 Bearer Token",
    )


def authenticate_websocket_user(
    websocket: WebSocket,
    *,
    task_id: str,
    ticket: str | None,
) -> AuthenticatedUser:
    """WebSocket 握手鉴权（优先 ?ticket=...，也支持非浏览器 Authorization Bearer 头）。"""
    auth_store: AuthStore = websocket.app.state.backend_ctx.auth_store
    bearer = _extract_bearer(websocket.headers.get("authorization"))
    if bearer:
        return auth_store.verify_access_token(bearer)
    if ticket:
        return auth_store.verify_stream_ticket(ticket, task_id=task_id, channel="ws")
    raise AuthenticationError("WebSocket 连接缺少有效的流票据或 Bearer Token")
