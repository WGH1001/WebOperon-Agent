# -*- coding: utf-8 -*-
"""W08 · 四角色 RBAC 权限矩阵与认证/鉴权 FastAPI 依赖。"""
from __future__ import annotations

from typing import Iterable

from fastapi import Header, HTTPException, Query, Request, WebSocket, status

from backend.auth_store import AuthenticationError, AuthStore
from backend.models import AuthenticatedUser, RoleKind, StreamChannelKind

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

ROLE_PERMISSIONS: dict[RoleKind, frozenset[str]] = {
    "OPERATOR": frozenset(
        {
            PERM_TASK_CREATE,
            PERM_TASK_READ,
            PERM_TASK_CLARIFY,
            PERM_TASK_TAKEOVER,
            PERM_TASK_CANCEL,
            PERM_LIVE_VIEW,
            PERM_ALLOWLIST_READ,
            PERM_STREAM_TICKET,
            PERM_SCRIPT_READ,
        }
    ),
    "APPROVER": frozenset(
        {
            PERM_APPROVAL_READ,
            PERM_APPROVAL_DECIDE,
            PERM_TASK_READ,
            PERM_LIVE_VIEW,
            PERM_ALLOWLIST_READ,
            PERM_STREAM_TICKET,
            PERM_SCRIPT_READ,
        }
    ),
    "SCRIPT_ADMIN": frozenset(
        {
            PERM_TENANT_MANAGE,
            PERM_VAULT_MANAGE,
            PERM_ALLOWLIST_READ,
            PERM_ALLOWLIST_CHECK,
            PERM_STORAGE_RECLAIM,
            PERM_TASK_READ,
            PERM_STREAM_TICKET,
            PERM_SCRIPT_READ,
            PERM_SCRIPT_MANAGE,
        }
    ),
    "AUDITOR": frozenset(
        {
            PERM_AUDIT_READ,
            PERM_TASK_READ,
            PERM_ALLOWLIST_READ,
            PERM_STREAM_TICKET,
            PERM_SCRIPT_READ,
        }
    ),
}


def has_permission(role: RoleKind, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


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
