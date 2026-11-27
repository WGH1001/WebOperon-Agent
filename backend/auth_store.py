# -*- coding: utf-8 -*-
"""W08 · 多租户账号持久化（scrypt）、HS256 JWT（fail-closed）与 60s 可续连流票据存储。"""
from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import threading
from typing import Any

from sqlalchemy import Boolean, Integer, String, Text, UniqueConstraint, delete, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from backend.models import AuthenticatedUser, RoleKind, StreamChannelKind
from core.db_engine import (
    PgNumericDecimalStr,
    PgTimestamptzIsoStr,
    create_db_engine,
    ensure_schema_exists,
)
from core.settings import AppSettings

_CENT = Decimal("0.01")


class AuthConfigurationError(ValueError):
    """JWT_SECRET_KEY 缺失或不足 32 字节时阻止启动（绝不内置默认密钥）。"""


class AuthenticationError(PermissionError):
    """Token/密码/作用域流票据无效、篡改或过期。"""


class _AuthBase(DeclarativeBase):
    pass


class TenantModel(_AuthBase):
    __tablename__ = "tenants"
    __table_args__ = {"schema": "backend"}

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    dual_review_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    dual_review_amount_threshold_yuan: Mapped[str | None] = mapped_column(
        PgNumericDecimalStr(scale=2), nullable=True
    )
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class UserModel(_AuthBase):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "username", name="uq_tenant_username"),
        {"schema": "backend"},
    )

    user_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class StreamTicketModel(_AuthBase):
    __tablename__ = "stream_tickets"
    __table_args__ = {"schema": "backend"}

    ticket_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False)
    channel: Mapped[str] = mapped_column(String(16), nullable=False)
    expires_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    first_used_at_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    use_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def decode_jwt_secret(raw: str | bytes | None, env_name: str = "JWT_SECRET_KEY") -> bytes:
    """解码并强制校验至少 32 字节（256-bit）JWT 签名密钥。"""
    if raw is None:
        env_val = os.environ.get(env_name, "").strip()
        if not env_val:
            raise AuthConfigurationError(
                f"JWT secret key missing in argument and env {env_name!r} (fail-closed)"
            )
        raw = env_val

    if isinstance(raw, bytes):
        key_bytes = raw
    else:
        text = raw.strip()
        if not text:
            raise AuthConfigurationError(f"JWT secret key is empty for env {env_name!r}")
        key_bytes = b""
        if len(text) >= 64:
            try:
                key_bytes = bytes.fromhex(text)
            except ValueError:
                key_bytes = b""
        if not key_bytes:
            try:
                dec = _b64url_decode(text)
                if len(dec) >= 32:
                    key_bytes = dec
            except Exception:
                key_bytes = b""
        if not key_bytes:
            key_bytes = text.encode("utf-8")

    if len(key_bytes) < 32:
        raise AuthConfigurationError(
            f"JWT secret key must be at least 32 bytes, got {len(key_bytes)} bytes"
        )
    return key_bytes


def hash_password_scrypt(password: str) -> str:
    """使用标准库 hashlib.scrypt + 16 字节随机盐派生不可逆密码摘要。"""
    if not password:
        raise ValueError("密码不能为空")
    salt = os.urandom(16)
    n_param, r_param, p_param = 16384, 8, 1
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n_param, r=r_param, p=p_param, dklen=32)
    return f"scrypt${n_param}${r_param}${p_param}${salt.hex()}${dk.hex()}"


def verify_password_scrypt(password: str, encoded_hash: str) -> bool:
    """恒定时间校验 scrypt 密码摘要。"""
    try:
        algo, n_s, r_s, p_s, salt_hex, dk_hex = encoded_hash.split("$", 5)
        if algo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


class AuthStore:
    """多租户用户、策略开关、HS256 JWT 与 60s 可续连流票据持久化存储。"""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        jwt_secret: str | bytes | None = None,
        settings: AppSettings | None = None,
        database_url: str | None = None,
    ) -> None:
        cfg = settings or AppSettings.from_env()
        self._jwt_key = decode_jwt_secret(jwt_secret, cfg.jwt_secret_key_env)
        self._jwt_expire_minutes = cfg.jwt_expire_minutes
        self._stream_ticket_ttl_sec = cfg.stream_ticket_ttl_sec
        self.db_path = Path(db_path) if db_path is not None else Path(cfg.backend_db_path)
        self._lock = threading.Lock()
        self._engine = create_db_engine(
            database_url=database_url,
            sqlite_path=self.db_path,
            settings=settings,
            enable_sqlite_wal=True,
        )
        ensure_schema_exists(self._engine, "backend")
        _AuthBase.metadata.create_all(self._engine)
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False, future=True)

    @staticmethod
    def generate_jwt_secret() -> str:
        """生成 32 字节（256-bit）URL-safe Base64 JWT 密钥。"""
        return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")

    @property
    def engine(self) -> Any:
        return self._engine

    def close(self) -> None:
        self._engine.dispose()

    def ensure_tenant(
        self,
        tenant_id: str,
        *,
        name: str = "",
        dual_review_enabled: bool = False,
        dual_review_amount_threshold_yuan: Decimal | None = None,
        now: datetime | None = None,
    ) -> TenantModel:
        now_iso = _ensure_utc(now).isoformat()
        thresh_str = (
            f"{dual_review_amount_threshold_yuan.quantize(_CENT, rounding=ROUND_HALF_UP):.2f}"
            if dual_review_amount_threshold_yuan is not None
            else None
        )
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id)
            if row is None:
                row = TenantModel(
                    tenant_id=tenant_id.strip(),
                    name=(name or tenant_id).strip(),
                    dual_review_enabled=dual_review_enabled,
                    dual_review_amount_threshold_yuan=thresh_str,
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(row)
                db.commit()
                db.refresh(row)
            return row

    def get_tenant_policy(self, tenant_id: str) -> TenantModel:
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id)
            if row is None:
                raise KeyError(f"Unknown tenant {tenant_id!r}")
            return row

    def update_tenant_policy(
        self,
        tenant_id: str,
        *,
        dual_review_enabled: bool | None = None,
        dual_review_amount_threshold_yuan: Decimal | None = None,
        clear_threshold: bool = False,
        now: datetime | None = None,
    ) -> TenantModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id)
            if row is None:
                raise KeyError(f"Unknown tenant {tenant_id!r}")
            if dual_review_enabled is not None:
                row.dual_review_enabled = dual_review_enabled
            if clear_threshold:
                row.dual_review_amount_threshold_yuan = None
            elif dual_review_amount_threshold_yuan is not None:
                row.dual_review_amount_threshold_yuan = (
                    f"{dual_review_amount_threshold_yuan.quantize(_CENT, rounding=ROUND_HALF_UP):.2f}"
                )
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def create_user(
        self,
        *,
        tenant_id: str,
        username: str,
        password: str,
        role: RoleKind,
        display_name: str = "",
        user_id: str | None = None,
        now: datetime | None = None,
    ) -> UserModel:
        now_iso = _ensure_utc(now).isoformat()
        clean_tid = tenant_id.strip()
        clean_uname = username.strip()
        uid = user_id or f"usr_{secrets.token_hex(8)}"
        pw_hash = hash_password_scrypt(password)
        with self._lock, self._session_factory() as db:
            if db.get(TenantModel, clean_tid) is None:
                db.add(
                    TenantModel(
                        tenant_id=clean_tid,
                        name=clean_tid,
                        dual_review_enabled=False,
                        dual_review_amount_threshold_yuan=None,
                        created_at_iso=now_iso,
                        updated_at_iso=now_iso,
                    )
                )
            existing = db.scalar(
                select(UserModel).where(
                    UserModel.tenant_id == clean_tid,
                    UserModel.username == clean_uname,
                )
            )
            if existing is not None:
                raise ValueError(f"User {clean_uname!r} already exists in tenant {clean_tid!r}")
            user = UserModel(
                user_id=uid,
                tenant_id=clean_tid,
                username=clean_uname,
                password_hash=pw_hash,
                role=role,
                display_name=(display_name or clean_uname).strip(),
                active=True,
                created_at_iso=now_iso,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            return user

    def list_users(self, tenant_id: str) -> list[UserModel]:
        with self._lock, self._session_factory() as db:
            stmt = select(UserModel).where(UserModel.tenant_id == tenant_id).order_by(UserModel.created_at_iso.asc())
            return list(db.scalars(stmt).all())

    def get_user(self, user_id: str) -> UserModel | None:
        with self._lock, self._session_factory() as db:
            return db.get(UserModel, user_id)

    def authenticate_user(self, tenant_id: str, username: str, password: str) -> UserModel:
        with self._lock, self._session_factory() as db:
            row = db.scalar(
                select(UserModel).where(
                    UserModel.tenant_id == tenant_id.strip(),
                    UserModel.username == username.strip(),
                )
            )
            if row is None or not row.active or not verify_password_scrypt(password, row.password_hash):
                raise AuthenticationError("用户名、密码或租户标识无效")
            return row

    def issue_access_token(
        self,
        user: UserModel,
        *,
        expires_minutes: int | None = None,
        now: datetime | None = None,
    ) -> tuple[str, str]:
        now_dt = _ensure_utc(now)
        exp_mins = expires_minutes if expires_minutes is not None else self._jwt_expire_minutes
        exp_dt = now_dt + timedelta(minutes=exp_mins)
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": user.user_id,
            "username": user.username,
            "tenant_id": user.tenant_id,
            "role": user.role,
            "iat": int(now_dt.timestamp()),
            "exp": int(exp_dt.timestamp()),
            "jti": f"jti_{secrets.token_hex(12)}",
        }
        signing_input = (
            f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
            f"{_b64url_encode(json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))}"
        )
        sig = hmac.new(self._jwt_key, signing_input.encode("ascii"), hashlib.sha256).digest()
        return f"{signing_input}.{_b64url_encode(sig)}", exp_dt.isoformat()

    def verify_access_token(self, token: str, *, now: datetime | None = None) -> AuthenticatedUser:
        parts = (token or "").strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("JWT 格式非法")
        head_b64, pay_b64, sig_b64 = parts
        signing_input = f"{head_b64}.{pay_b64}".encode("ascii")
        expected_sig = hmac.new(self._jwt_key, signing_input, hashlib.sha256).digest()
        try:
            actual_sig = _b64url_decode(sig_b64)
            header = json.loads(_b64url_decode(head_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(pay_b64).decode("utf-8"))
        except Exception:
            raise AuthenticationError("JWT 解码失败") from None

        if not hmac.compare_digest(actual_sig, expected_sig):
            raise AuthenticationError("JWT 签名校验失败")
        if header.get("alg") != "HS256":
            raise AuthenticationError("不支持的 JWT 算法")

        now_ts = int(_ensure_utc(now).timestamp())
        exp_ts = int(payload.get("exp") or 0)
        if now_ts >= exp_ts:
            raise AuthenticationError("JWT 已过期")

        user_id = str(payload.get("sub") or "")
        tenant_id = str(payload.get("tenant_id") or "")
        role = str(payload.get("role") or "")
        jti = str(payload.get("jti") or "")
        user_row = self.get_user(user_id)
        if user_row is None or not user_row.active:
            raise AuthenticationError("用户不存在或已停用")
        if user_row.tenant_id != tenant_id or user_row.role != role:
            raise AuthenticationError("Token 租户或角色与账本不匹配")

        return AuthenticatedUser(
            user_id=user_row.user_id,
            username=user_row.username,
            tenant_id=user_row.tenant_id,
            role=user_row.role,  # type: ignore[arg-type]
            display_name=user_row.display_name,
            jti=jti,
            active=True,
        )

    def prune_expired_tickets(self, *, now: datetime | None = None) -> int:
        """清理已过期的短时作用域流票据行，防止 stream_tickets 表长期膨胀。"""
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            res = db.execute(delete(StreamTicketModel).where(StreamTicketModel.expires_at_iso < now_iso))
            db.commit()
            return int(res.rowcount or 0)

    def issue_stream_ticket(
        self,
        user: AuthenticatedUser,
        *,
        task_id: str,
        channel: StreamChannelKind,
        ttl_sec: int | None = None,
        now: datetime | None = None,
    ) -> tuple[str, int, str]:
        """签发短时作用域流票据：默认 60s TTL 内绑定 (user_id, tenant_id, task_id, channel) 可复用重连。"""
        now_dt = _ensure_utc(now)
        eff_ttl = ttl_sec if ttl_sec is not None else self._stream_ticket_ttl_sec
        expires_dt = now_dt + timedelta(seconds=eff_ttl)
        raw_ticket = f"stk_{secrets.token_urlsafe(24)}"
        ticket_hash = hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()
        with self._lock, self._session_factory() as db:
            db.execute(delete(StreamTicketModel).where(StreamTicketModel.expires_at_iso < now_dt.isoformat()))
            db.add(
                StreamTicketModel(
                    ticket_sha256=ticket_hash,
                    user_id=user.user_id,
                    tenant_id=user.tenant_id,
                    task_id=task_id,
                    channel=channel,
                    expires_at_iso=expires_dt.isoformat(),
                    first_used_at_iso=None,
                    use_count=0,
                    created_at_iso=now_dt.isoformat(),
                )
            )
            db.commit()
        return raw_ticket, eff_ttl, expires_dt.isoformat()

    def verify_stream_ticket(
        self,
        ticket: str,
        *,
        task_id: str,
        channel: StreamChannelKind,
        now: datetime | None = None,
    ) -> AuthenticatedUser:
        """校验短时作用域流票据：TTL 内同作用域续连放行并记录首次使用与使用次数；越界/过期 401。"""
        clean = (ticket or "").strip()
        if not clean:
            raise AuthenticationError("流票据缺失")
        now_dt = _ensure_utc(now)
        ticket_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        with self._lock, self._session_factory() as db:
            rec = db.get(StreamTicketModel, ticket_hash)
            if rec is None:
                raise AuthenticationError("流票据不存在或已失效")
            expires_dt = _ensure_utc(datetime.fromisoformat(rec.expires_at_iso))
            if now_dt > expires_dt:
                raise AuthenticationError("流票据已过期，请重新签发")
            if rec.task_id != task_id:
                raise AuthenticationError("流票据与目标 task_id 不匹配")
            if rec.channel != channel:
                raise AuthenticationError("流票据通道与目标不匹配")
            user_row = db.get(UserModel, rec.user_id)
            if user_row is None or not user_row.active or user_row.tenant_id != rec.tenant_id:
                raise AuthenticationError("流票据绑定用户或租户无效")

            if rec.first_used_at_iso is None:
                rec.first_used_at_iso = now_dt.isoformat()
            rec.use_count += 1
            db.commit()

            return AuthenticatedUser(
                user_id=user_row.user_id,
                username=user_row.username,
                tenant_id=user_row.tenant_id,
                role=user_row.role,  # type: ignore[arg-type]
                display_name=user_row.display_name,
                jti=f"ticket:{ticket_hash[:12]}",
                active=True,
            )
