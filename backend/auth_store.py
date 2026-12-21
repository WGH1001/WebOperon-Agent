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
from typing import Any, Literal

from sqlalchemy import Boolean, Integer, String, Text, UniqueConstraint, delete, func, select, text, update
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from backend.models import LEGACY_ROLE_MAP, AuthenticatedUser, RoleKind, StreamChannelKind, normalize_role
from core.credential_vault import decrypt_aes_gcm_text, encrypt_aes_gcm_text, mask_api_key
from core.db_engine import (
    PgNumericDecimalStr,
    PgTimestamptzIsoStr,
    create_db_engine,
    ensure_schema_exists,
)
from core.settings import AppSettings

_CENT = Decimal("0.01")
_COST_QUANT = Decimal("0.0001")


class AuthConfigurationError(ValueError):
    """JWT_SECRET_KEY 缺失或不足 32 字节时阻止启动（绝不内置默认密钥）。"""


class AuthenticationError(PermissionError):
    """Token/密码/作用域流票据无效、篡改或过期。"""


class PasswordPolicyViolationError(ValueError):
    """密码不满足租户复杂度策略时抛出（对应 HTTP 400 PASSWORD_POLICY_VIOLATION）。"""


def validate_password_against_policy(password: str, tenant: "TenantModel | None") -> None:
    """按租户密码策略统一校验密码强度，不满足时抛出 PasswordPolicyViolationError。"""
    raw = str(password or "")
    min_len = max(8, min(32, int(getattr(tenant, "password_min_length", 8) or 8)))
    missing: list[str] = []
    if len(raw) < min_len:
        missing.append(f"长度至少 {min_len} 位")
    if bool(getattr(tenant, "password_require_upper", False)) and not any(ch.isupper() for ch in raw):
        missing.append("至少包含 1 个大写字母")
    if bool(getattr(tenant, "password_require_lower", False)) and not any(ch.islower() for ch in raw):
        missing.append("至少包含 1 个小写字母")
    if bool(getattr(tenant, "password_require_digit", False)) and not any(ch.isdigit() for ch in raw):
        missing.append("至少包含 1 个数字")
    if bool(getattr(tenant, "password_require_special", False)) and not any(
        (not ch.isalnum()) and (not ch.isspace()) for ch in raw
    ):
        missing.append("至少包含 1 个特殊字符")
    if missing:
        raise PasswordPolicyViolationError("密码不符合安全策略：" + "；".join(missing))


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
    strict_admin_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    strict_allowlist_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    allow_user_byok: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    free_browse_allow_private_ip: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    login_captcha_required: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    login_agreement_required: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    password_min_length: Mapped[int] = mapped_column(Integer, nullable=False, default=8)
    password_require_upper: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    password_require_lower: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    password_require_digit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    password_require_special: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    brand_title: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    brand_subtitle: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    brand_logo_data_url: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    brand_theme: Mapped[str] = mapped_column(String(24), nullable=False, default="light")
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
    department_code: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    position_code: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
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


class TenantModelConfigORM(_AuthBase):
    """租户级自定义模型、通道与 BYOK 密文凭证表（AES-256-GCM 独立加密落盘，严禁混入 Vault）。"""

    __tablename__ = "tenant_model_configs"
    __table_args__ = {"schema": "backend"}

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    preferred_channel_env: Mapped[str | None] = mapped_column(String(16), nullable=True)
    text_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vision_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    require_byok_vision: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    custom_base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    api_key_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    api_key_nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    api_key_masked: Mapped[str | None] = mapped_column(String(32), nullable=True)
    default_tier: Mapped[str | None] = mapped_column(String(16), nullable=True)
    default_max_steps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_max_vision_calls: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_max_total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_max_cost_rmb: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_in_per_1k: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_out_per_1k: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_in_per_1m: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_out_per_1m: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at_iso: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(String(64), nullable=False)


class UserModelConfigORM(_AuthBase):
    """W13.5 · 个人模型、通道与 BYOK 密文凭证表（AES-256-GCM 独立加密，AAD 绑定 tenant_id + user_id）。"""

    __tablename__ = "user_model_configs"
    __table_args__ = {"schema": "backend"}

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    preferred_channel_env: Mapped[str | None] = mapped_column(String(16), nullable=True)
    text_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vision_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    require_byok_vision: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    custom_base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    api_key_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    api_key_nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    api_key_masked: Mapped[str | None] = mapped_column(String(32), nullable=True)
    default_tier: Mapped[str | None] = mapped_column(String(16), nullable=True)
    default_max_steps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_max_vision_calls: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_max_total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_max_cost_rmb: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_in_per_1k: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_out_per_1k: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_in_per_1m: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_price_out_per_1m: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at_iso: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(String(64), nullable=False)


def _model_config_aad(tenant_id: str) -> bytes:
    return f"{tenant_id.strip()}|tenant_model_config|api_key".encode("utf-8")


def _user_model_config_aad(tenant_id: str, user_id: str) -> bytes:
    return f"{tenant_id.strip()}|{user_id.strip()}|user_model_config|api_key".encode("utf-8")


def _format_decimal_4dp(val: Decimal | str | None) -> str | None:
    if val is None:
        return None
    dec = val if isinstance(val, Decimal) else Decimal(str(val).strip())
    return f"{dec.quantize(_COST_QUANT, rounding=ROUND_HALF_UP):.4f}"


def _is_blank_decimal(val: Decimal | str | None) -> bool:
    return val is None or (isinstance(val, str) and not val.strip())


def _resolve_stored_price_pair(
    *,
    per_1m: Decimal | str | None,
    per_1k: Decimal | str | None,
) -> tuple[str | None, str | None]:
    """W32 · 单价双向同步：返回 (存库 per_1m 4dp 字符串, 兼容 per_1k 4dp 字符串)。

    - 提供 per_1m：精存 per_1m，并按 per_1m / 1000 派生兼容列 per_1k；
    - 仅提供 per_1k：按旧口径存 per_1k，并 × 1000 派生 per_1m；
    - 均为空：两对列同步置 None（计为「未计量」）。
    """
    if not _is_blank_decimal(per_1m):
        fmt_1m = _format_decimal_4dp(per_1m)
        fmt_1k = _format_decimal_4dp(Decimal(fmt_1m) / Decimal("1000")) if fmt_1m is not None else None
        return fmt_1m, fmt_1k
    if not _is_blank_decimal(per_1k):
        fmt_1k = _format_decimal_4dp(per_1k)
        fmt_1m = _format_decimal_4dp(Decimal(fmt_1k) * Decimal("1000")) if fmt_1k is not None else None
        return fmt_1m, fmt_1k
    return None, None


def _backfill_model_config_per_1m_columns(conn: Any, *, schema_prefix: str) -> None:
    """W32 · 幂等回填历史仅含 *_per_1k 的模型配置记录到 *_per_1m（Decimal × 1000）。"""
    for cfg_tbl, pk_cols in (
        ("tenant_model_configs", ("tenant_id",)),
        ("user_model_configs", ("tenant_id", "user_id")),
    ):
        fq_tbl = f"{schema_prefix}{cfg_tbl}"
        pk_sql = ", ".join(pk_cols)
        where_sql = " AND ".join(f"{c} = :{c}" for c in pk_cols)
        rows = conn.execute(
            text(
                f"SELECT {pk_sql}, tenant_price_in_per_1k, tenant_price_out_per_1k, "
                f"tenant_price_in_per_1m, tenant_price_out_per_1m FROM {fq_tbl} "
                "WHERE tenant_price_in_per_1m IS NULL OR tenant_price_out_per_1m IS NULL"
            )
        ).fetchall()
        for row in rows:
            rec = dict(row._mapping)
            if rec.get("tenant_price_in_per_1m") is None and rec.get("tenant_price_in_per_1k"):
                rec["tenant_price_in_per_1m"] = _format_decimal_4dp(
                    Decimal(str(rec["tenant_price_in_per_1k"])) * Decimal("1000")
                )
            if rec.get("tenant_price_out_per_1m") is None and rec.get("tenant_price_out_per_1k"):
                rec["tenant_price_out_per_1m"] = _format_decimal_4dp(
                    Decimal(str(rec["tenant_price_out_per_1k"])) * Decimal("1000")
                )
            if rec.get("tenant_price_in_per_1m") is None and rec.get("tenant_price_out_per_1m") is None:
                continue
            params = {c: rec[c] for c in pk_cols}
            params["in_1m"] = rec.get("tenant_price_in_per_1m")
            params["out_1m"] = rec.get("tenant_price_out_per_1m")
            conn.execute(
                text(
                    f"UPDATE {fq_tbl} SET tenant_price_in_per_1m = :in_1m, "
                    f"tenant_price_out_per_1m = :out_1m WHERE {where_sql}"
                ),
                params,
            )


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
        vault_master_key: str | bytes | None = None,
        vault_master_key_env: str | None = None,
    ) -> None:
        cfg = settings or AppSettings.from_env()
        self._jwt_key = decode_jwt_secret(jwt_secret, cfg.jwt_secret_key_env)
        self._jwt_expire_minutes = cfg.jwt_expire_minutes
        self._stream_ticket_ttl_sec = cfg.stream_ticket_ttl_sec
        self._vault_master_key = vault_master_key
        self._vault_master_key_env = vault_master_key_env or cfg.vault_master_key_env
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
        self._ensure_schema_and_migrate_roles()
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False, future=True)

    def _ensure_schema_and_migrate_roles(self) -> None:
        with self._lock:
            with self._engine.begin() as conn:
                if self._engine.dialect.name == "sqlite":
                    cols = {
                        str(r[1])
                        for r in conn.execute(text("PRAGMA table_info(tenants)")).fetchall()
                    }
                    if "strict_admin_approval" not in cols:
                        conn.execute(
                            text(
                                "ALTER TABLE tenants ADD COLUMN strict_admin_approval BOOLEAN NOT NULL DEFAULT 0"
                            )
                        )
                    if "allow_user_byok" not in cols:
                        conn.execute(
                            text(
                                "ALTER TABLE tenants ADD COLUMN allow_user_byok BOOLEAN NOT NULL DEFAULT 1"
                            )
                        )
                    if "strict_allowlist_mode" not in cols:
                        conn.execute(
                            text(
                                "ALTER TABLE tenants ADD COLUMN strict_allowlist_mode BOOLEAN NOT NULL DEFAULT 1"
                            )
                        )
                    for col_name, ddl in (
                        ("login_captcha_required", "BOOLEAN"),
                        ("login_agreement_required", "BOOLEAN"),
                        ("password_min_length", "INTEGER NOT NULL DEFAULT 8"),
                        ("password_require_upper", "BOOLEAN NOT NULL DEFAULT 0"),
                        ("password_require_lower", "BOOLEAN NOT NULL DEFAULT 0"),
                        ("password_require_digit", "BOOLEAN NOT NULL DEFAULT 0"),
                        ("password_require_special", "BOOLEAN NOT NULL DEFAULT 0"),
                        ("brand_title", "VARCHAR(64) NOT NULL DEFAULT ''"),
                        ("brand_subtitle", "VARCHAR(128) NOT NULL DEFAULT ''"),
                        ("brand_logo_data_url", "TEXT"),
                        ("brand_theme", "VARCHAR(24) NOT NULL DEFAULT 'light'"),
                        ("free_browse_allow_private_ip", "BOOLEAN"),
                    ):
                        if col_name not in cols:
                            conn.execute(text(f"ALTER TABLE tenants ADD COLUMN {col_name} {ddl}"))
                    user_cols = {
                        str(r[1])
                        for r in conn.execute(text("PRAGMA table_info(users)")).fetchall()
                    }
                    for col_name, ddl in (
                        ("department_code", "VARCHAR(64)"),
                        ("position_code", "VARCHAR(64)"),
                    ):
                        if user_cols and col_name not in user_cols:
                            conn.execute(text(f"ALTER TABLE users ADD COLUMN {col_name} {ddl}"))
                    for cfg_tbl in ("tenant_model_configs", "user_model_configs"):
                        cfg_cols = {
                            str(r[1])
                            for r in conn.execute(text(f"PRAGMA table_info({cfg_tbl})")).fetchall()
                        }
                        if cfg_cols:
                            if "default_max_total_tokens" not in cfg_cols:
                                conn.execute(
                                    text(
                                        f"ALTER TABLE {cfg_tbl} ADD COLUMN default_max_total_tokens INTEGER"
                                    )
                                )
                            for price_col in (
                                "tenant_price_in_per_1m",
                                "tenant_price_out_per_1m",
                            ):
                                if price_col not in cfg_cols:
                                    conn.execute(
                                        text(
                                            f"ALTER TABLE {cfg_tbl} ADD COLUMN {price_col} VARCHAR(32)"
                                        )
                                    )
                    _backfill_model_config_per_1m_columns(conn, schema_prefix="")
                else:
                    conn.execute(
                        text(
                            "ALTER TABLE backend.tenants ADD COLUMN IF NOT EXISTS strict_admin_approval BOOLEAN NOT NULL DEFAULT FALSE"
                        )
                    )
                    conn.execute(
                        text(
                            "ALTER TABLE backend.tenants ADD COLUMN IF NOT EXISTS allow_user_byok BOOLEAN NOT NULL DEFAULT TRUE"
                        )
                    )
                    conn.execute(
                        text(
                            "ALTER TABLE backend.tenants ADD COLUMN IF NOT EXISTS strict_allowlist_mode BOOLEAN NOT NULL DEFAULT TRUE"
                        )
                    )
                    for col_name, ddl in (
                        ("login_captcha_required", "BOOLEAN"),
                        ("login_agreement_required", "BOOLEAN"),
                        ("password_min_length", "INTEGER NOT NULL DEFAULT 8"),
                        ("password_require_upper", "BOOLEAN NOT NULL DEFAULT FALSE"),
                        ("password_require_lower", "BOOLEAN NOT NULL DEFAULT FALSE"),
                        ("password_require_digit", "BOOLEAN NOT NULL DEFAULT FALSE"),
                        ("password_require_special", "BOOLEAN NOT NULL DEFAULT FALSE"),
                        ("brand_title", "VARCHAR(64) NOT NULL DEFAULT ''"),
                        ("brand_subtitle", "VARCHAR(128) NOT NULL DEFAULT ''"),
                        ("brand_logo_data_url", "TEXT"),
                        ("brand_theme", "VARCHAR(24) NOT NULL DEFAULT 'light'"),
                        ("free_browse_allow_private_ip", "BOOLEAN"),
                    ):
                        conn.execute(
                            text(
                                f"ALTER TABLE backend.tenants ADD COLUMN IF NOT EXISTS {col_name} {ddl}"
                            )
                        )
                    for col_name, ddl in (
                        ("department_code", "VARCHAR(64)"),
                        ("position_code", "VARCHAR(64)"),
                    ):
                        conn.execute(
                            text(
                                f"ALTER TABLE backend.users ADD COLUMN IF NOT EXISTS {col_name} {ddl}"
                            )
                        )
                    conn.execute(
                        text(
                            "ALTER TABLE backend.tenant_model_configs ADD COLUMN IF NOT EXISTS default_max_total_tokens INTEGER"
                        )
                    )
                    conn.execute(
                        text(
                            "ALTER TABLE backend.user_model_configs ADD COLUMN IF NOT EXISTS default_max_total_tokens INTEGER"
                        )
                    )
                    for cfg_tbl in ("tenant_model_configs", "user_model_configs"):
                        conn.execute(
                            text(
                                f"ALTER TABLE backend.{cfg_tbl} ADD COLUMN IF NOT EXISTS tenant_price_in_per_1m VARCHAR(32)"
                            )
                        )
                        conn.execute(
                            text(
                                f"ALTER TABLE backend.{cfg_tbl} ADD COLUMN IF NOT EXISTS tenant_price_out_per_1m VARCHAR(32)"
                            )
                        )
                    _backfill_model_config_per_1m_columns(conn, schema_prefix="backend.")
                for old_role, new_role in LEGACY_ROLE_MAP.items():
                    conn.execute(
                        update(UserModel)
                        .where(UserModel.role == old_role)
                        .values(role=new_role)
                    )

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
        strict_admin_approval: bool = False,
        strict_allowlist_mode: bool = True,
        allow_user_byok: bool = True,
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
                    strict_admin_approval=bool(strict_admin_approval),
                    strict_allowlist_mode=bool(strict_allowlist_mode),
                    allow_user_byok=bool(allow_user_byok),
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(row)
                db.commit()
                db.refresh(row)
            return row

    def get_tenant_or_none(self, tenant_id: str) -> TenantModel | None:
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            return None
        with self._lock, self._session_factory() as db:
            return db.get(TenantModel, clean_tid)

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
        strict_admin_approval: bool | None = None,
        strict_allowlist_mode: bool | None = None,
        allow_user_byok: bool | None = None,
        free_browse_allow_private_ip: bool | None = None,
        set_free_browse_allow_private_ip: bool = False,
        login_captcha_required: bool | None = None,
        set_login_captcha: bool = False,
        login_agreement_required: bool | None = None,
        set_login_agreement: bool = False,
        password_min_length: int | None = None,
        password_require_upper: bool | None = None,
        password_require_lower: bool | None = None,
        password_require_digit: bool | None = None,
        password_require_special: bool | None = None,
        now: datetime | None = None,
    ) -> TenantModel:
        if password_min_length is not None and not (8 <= int(password_min_length) <= 32):
            raise ValueError("password_min_length 必须在 8 至 32 之间")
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
            if strict_admin_approval is not None:
                row.strict_admin_approval = bool(strict_admin_approval)
            if strict_allowlist_mode is not None:
                row.strict_allowlist_mode = bool(strict_allowlist_mode)
            if allow_user_byok is not None:
                row.allow_user_byok = bool(allow_user_byok)
            if set_free_browse_allow_private_ip or free_browse_allow_private_ip is not None:
                row.free_browse_allow_private_ip = (
                    None if free_browse_allow_private_ip is None else bool(free_browse_allow_private_ip)
                )
            if set_login_captcha or login_captcha_required is not None:
                row.login_captcha_required = login_captcha_required
            if set_login_agreement or login_agreement_required is not None:
                row.login_agreement_required = login_agreement_required
            if password_min_length is not None:
                row.password_min_length = int(password_min_length)
            if password_require_upper is not None:
                row.password_require_upper = bool(password_require_upper)
            if password_require_lower is not None:
                row.password_require_lower = bool(password_require_lower)
            if password_require_digit is not None:
                row.password_require_digit = bool(password_require_digit)
            if password_require_special is not None:
                row.password_require_special = bool(password_require_special)
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def get_tenant_branding(self, tenant_id: str) -> dict[str, Any]:
        clean_tid = str(tenant_id or "").strip()
        row = self.get_tenant_or_none(clean_tid) if clean_tid else None
        if row is None:
            return {
                "tenant_id": clean_tid,
                "brand_title": "",
                "brand_subtitle": "",
                "brand_logo_data_url": None,
                "brand_theme": "light",
                "updated_at_iso": "",
            }
        raw_theme = str(getattr(row, "brand_theme", "light") or "light").strip()
        eff_theme = raw_theme if raw_theme in {"light", "dark", "slate"} else "light"
        return {
            "tenant_id": row.tenant_id,
            "brand_title": str(getattr(row, "brand_title", "") or ""),
            "brand_subtitle": str(getattr(row, "brand_subtitle", "") or ""),
            "brand_logo_data_url": getattr(row, "brand_logo_data_url", None),
            "brand_theme": eff_theme,
            "updated_at_iso": str(getattr(row, "updated_at_iso", "") or ""),
        }

    def update_tenant_branding(
        self,
        tenant_id: str,
        *,
        brand_title: str | None = None,
        brand_subtitle: str | None = None,
        brand_theme: str | None = None,
        clear_logo: bool = False,
        now: datetime | None = None,
    ) -> TenantModel:
        if brand_theme is not None and brand_theme not in {"light", "dark", "slate"}:
            raise ValueError(f"不支持的主题样式 {brand_theme!r}，仅允许 light / dark / slate")
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id.strip())
            if row is None:
                raise KeyError(f"Unknown tenant {tenant_id!r}")
            if brand_title is not None:
                row.brand_title = brand_title.strip()[:64]
            if brand_subtitle is not None:
                row.brand_subtitle = brand_subtitle.strip()[:128]
            if brand_theme is not None:
                row.brand_theme = brand_theme
            if clear_logo:
                row.brand_logo_data_url = None
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def update_tenant_logo(
        self,
        tenant_id: str,
        *,
        logo_data_url: str | None,
        now: datetime | None = None,
    ) -> TenantModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id.strip())
            if row is None:
                raise KeyError(f"Unknown tenant {tenant_id!r}")
            row.brand_logo_data_url = logo_data_url
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def restore_tenant_branding_snapshot(self, tenant_id: str, snapshot: dict[str, Any]) -> None:
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id.strip())
            if row is not None:
                row.brand_title = str(snapshot.get("brand_title") or "")[:64]
                row.brand_subtitle = str(snapshot.get("brand_subtitle") or "")[:128]
                row.brand_logo_data_url = snapshot.get("brand_logo_data_url")
                raw_theme = str(snapshot.get("brand_theme") or "light").strip()
                row.brand_theme = raw_theme if raw_theme in {"light", "dark", "slate"} else "light"
                if snapshot.get("updated_at_iso"):
                    row.updated_at_iso = str(snapshot["updated_at_iso"])
                db.commit()

    def create_user(
        self,
        *,
        tenant_id: str,
        username: str,
        password: str,
        role: str,
        display_name: str = "",
        department_code: str | None = None,
        position_code: str | None = None,
        user_id: str | None = None,
        now: datetime | None = None,
    ) -> UserModel:
        now_iso = _ensure_utc(now).isoformat()
        clean_tid = tenant_id.strip()
        clean_uname = username.strip()
        eff_role = normalize_role(role)
        clean_dept = (department_code or "").strip()[:64] or None
        clean_pos = (position_code or "").strip()[:64] or None
        uid = user_id or f"usr_{secrets.token_hex(8)}"
        with self._lock, self._session_factory() as db:
            tenant_row = db.get(TenantModel, clean_tid)
            if tenant_row is None:
                tenant_row = TenantModel(
                    tenant_id=clean_tid,
                    name=clean_tid,
                    dual_review_enabled=False,
                    dual_review_amount_threshold_yuan=None,
                    strict_admin_approval=False,
                    strict_allowlist_mode=True,
                    allow_user_byok=True,
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(tenant_row)
            existing = db.scalar(
                select(UserModel).where(
                    UserModel.tenant_id == clean_tid,
                    UserModel.username == clean_uname,
                )
            )
            if existing is not None:
                raise ValueError(f"User {clean_uname!r} already exists in tenant {clean_tid!r}")
            validate_password_against_policy(password, tenant_row)
            pw_hash = hash_password_scrypt(password)
            user = UserModel(
                user_id=uid,
                tenant_id=clean_tid,
                username=clean_uname,
                password_hash=pw_hash,
                role=eff_role,
                display_name=(display_name or clean_uname).strip(),
                department_code=clean_dept,
                position_code=clean_pos,
                active=True,
                created_at_iso=now_iso,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            return user

    def update_user(
        self,
        *,
        tenant_id: str,
        user_id: str,
        active: bool | None = None,
        role: RoleKind | None = None,
        display_name: str | None = None,
        department_code: str | None = None,
        set_department_code: bool = False,
        position_code: str | None = None,
        set_position_code: bool = False,
    ) -> UserModel:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is None or row.tenant_id != clean_tid:
                raise KeyError(f"User {clean_uid!r} not found in tenant {clean_tid!r}")
            target_active = bool(active) if active is not None else bool(row.active)
            target_role = normalize_role(role) if role is not None else normalize_role(row.role)
            if normalize_role(row.role) == "ADMIN" and bool(row.active):
                if (not target_active) or (target_role != "ADMIN"):
                    other_admins = list(
                        db.scalars(
                            select(UserModel).where(
                                UserModel.tenant_id == clean_tid,
                                UserModel.user_id != clean_uid,
                                UserModel.active.is_(True),
                                UserModel.role.in_(("ADMIN", "SCRIPT_ADMIN")),
                            )
                        ).all()
                    )
                    if not other_admins:
                        raise ValueError("不可停用或降级租户内最后一个管理员账号")
            if active is not None:
                row.active = bool(active)
            if role is not None:
                row.role = target_role
            if display_name is not None:
                row.display_name = display_name.strip() or row.username
            if set_department_code or department_code is not None:
                row.department_code = (department_code or "").strip()[:64] or None
            if set_position_code or position_code is not None:
                row.position_code = (position_code or "").strip()[:64] or None
            db.commit()
            db.refresh(row)
            return row

    def reset_user_password_by_id(
        self,
        *,
        tenant_id: str,
        user_id: str,
        password: str,
    ) -> UserModel:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is None or row.tenant_id != clean_tid:
                raise KeyError(f"User {clean_uid!r} not found in tenant {clean_tid!r}")
            tenant_row = db.get(TenantModel, clean_tid)
            validate_password_against_policy(password, tenant_row)
            row.password_hash = hash_password_scrypt(password)
            db.commit()
            db.refresh(row)
            return row

    def change_own_password(
        self,
        *,
        tenant_id: str,
        user_id: str,
        new_password: str,
    ) -> tuple[UserModel, str]:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is None or row.tenant_id != clean_tid:
                raise KeyError(f"User {clean_uid!r} not found in tenant {clean_tid!r}")
            tenant_row = db.get(TenantModel, clean_tid)
            validate_password_against_policy(new_password, tenant_row)
            old_hash = row.password_hash
            row.password_hash = hash_password_scrypt(new_password)
            db.commit()
            db.refresh(row)
            return row, old_hash

    def get_user_for_tenant(self, *, tenant_id: str, user_id: str) -> UserModel | None:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is None or row.tenant_id != clean_tid:
                return None
            return row

    def delete_user(self, *, tenant_id: str, user_id: str) -> None:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is not None and row.tenant_id == clean_tid:
                db.delete(row)
                db.commit()

    def restore_user_snapshot(
        self,
        *,
        tenant_id: str,
        user_id: str,
        active: bool,
        role: str,
        display_name: str,
        department_code: str | None = None,
        set_department_code: bool = False,
        position_code: str | None = None,
        set_position_code: bool = False,
    ) -> None:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is not None and row.tenant_id == clean_tid:
                row.active = bool(active)
                row.role = str(role)
                row.display_name = str(display_name)
                if set_department_code:
                    row.department_code = department_code
                if set_position_code:
                    row.position_code = position_code
                db.commit()

    def restore_user_password_hash(
        self,
        *,
        tenant_id: str,
        user_id: str,
        password_hash: str,
    ) -> None:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        with self._lock, self._session_factory() as db:
            row = db.get(UserModel, clean_uid)
            if row is not None and row.tenant_id == clean_tid:
                row.password_hash = password_hash
                db.commit()

    def restore_tenant_policy_snapshot(self, tenant_id: str, snapshot: dict[str, Any]) -> None:
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModel, tenant_id.strip())
            if row is not None:
                row.dual_review_enabled = bool(snapshot.get("dual_review_enabled", False))
                row.dual_review_amount_threshold_yuan = snapshot.get("dual_review_amount_threshold_yuan")
                row.strict_admin_approval = bool(snapshot.get("strict_admin_approval", False))
                row.strict_allowlist_mode = bool(snapshot.get("strict_allowlist_mode", True))
                row.allow_user_byok = bool(snapshot.get("allow_user_byok", True))
                row.free_browse_allow_private_ip = snapshot.get("free_browse_allow_private_ip")
                row.login_captcha_required = snapshot.get("login_captcha_required")
                row.login_agreement_required = snapshot.get("login_agreement_required")
                row.password_min_length = int(snapshot.get("password_min_length", 8) or 8)
                row.password_require_upper = bool(snapshot.get("password_require_upper", False))
                row.password_require_lower = bool(snapshot.get("password_require_lower", False))
                row.password_require_digit = bool(snapshot.get("password_require_digit", False))
                row.password_require_special = bool(snapshot.get("password_require_special", False))
                if snapshot.get("updated_at_iso"):
                    row.updated_at_iso = str(snapshot["updated_at_iso"])
                db.commit()

    def reset_user_password(
        self,
        *,
        tenant_id: str,
        username: str,
        password: str,
        now: datetime | None = None,
    ) -> UserModel:
        _ = now
        if not password or len(password) < 8:
            raise ValueError("密码不能为空且长度至少 8 位")
        clean_tid = tenant_id.strip()
        clean_uname = username.strip()
        pw_hash = hash_password_scrypt(password)
        with self._lock, self._session_factory() as db:
            row = db.scalar(
                select(UserModel).where(
                    UserModel.tenant_id == clean_tid,
                    UserModel.username == clean_uname,
                )
            )
            if row is None:
                raise KeyError(f"User {clean_uname!r} not found in tenant {clean_tid!r}")
            row.password_hash = pw_hash
            db.commit()
            db.refresh(row)
            return row

    def list_users(
        self,
        tenant_id: str,
        *,
        q: str | None = None,
        role: str | None = None,
        active: bool | None = None,
        department_code: str | None = None,
        sort_by: str = "created_at",
        sort_order: str = "asc",
    ) -> list[UserModel]:
        clean_q = str(q or "").strip().lower()
        clean_role = normalize_role(role) if role and str(role).strip() else None
        clean_dept = str(department_code or "").strip() or None
        eff_sort_by = str(sort_by or "created_at").strip()
        eff_order = str(sort_order or "asc").strip().lower()
        with self._lock, self._session_factory() as db:
            stmt = select(UserModel).where(UserModel.tenant_id == tenant_id.strip())
            if clean_role is not None:
                stmt = stmt.where(UserModel.role == clean_role)
            if active is not None:
                stmt = stmt.where(UserModel.active.is_(bool(active)))
            if clean_dept is not None:
                stmt = stmt.where(UserModel.department_code == clean_dept)
            rows = list(db.scalars(stmt.order_by(UserModel.created_at_iso.asc())).all())
        if clean_q:
            rows = [
                r
                for r in rows
                if clean_q in str(r.username or "").lower()
                or clean_q in str(r.display_name or "").lower()
                or clean_q in str(r.department_code or "").lower()
                or clean_q in str(r.position_code or "").lower()
            ]
        reverse = eff_order == "desc"
        if eff_sort_by == "username":
            rows.sort(key=lambda r: (str(r.username or "").lower(), str(r.created_at_iso)), reverse=reverse)
        elif eff_sort_by == "role":
            rows.sort(key=lambda r: (str(r.role or ""), str(r.username or "").lower()), reverse=reverse)
        else:
            rows.sort(key=lambda r: (str(r.created_at_iso), str(r.user_id)), reverse=reverse)
        return rows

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
            "role": normalize_role(user.role),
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
        raw_role = str(payload.get("role") or "")
        jti = str(payload.get("jti") or "")
        user_row = self.get_user(user_id)
        if user_row is None or not user_row.active:
            raise AuthenticationError("用户不存在或已停用")
        try:
            eff_claim_role = normalize_role(raw_role)
            eff_db_role = normalize_role(user_row.role)
        except ValueError:
            raise AuthenticationError("Token 角色无效") from None
        if user_row.tenant_id != tenant_id or eff_db_role != eff_claim_role:
            raise AuthenticationError("Token 租户或角色与账本不匹配")

        return AuthenticatedUser(
            user_id=user_row.user_id,
            username=user_row.username,
            tenant_id=user_row.tenant_id,
            role=eff_db_role,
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

            try:
                eff_db_role = normalize_role(user_row.role)
            except ValueError:
                raise AuthenticationError("流票据绑定角色无效") from None

            return AuthenticatedUser(
                user_id=user_row.user_id,
                username=user_row.username,
                tenant_id=user_row.tenant_id,
                role=eff_db_role,
                display_name=user_row.display_name,
                jti=f"ticket:{ticket_hash[:12]}",
                active=True,
            )

    def get_tenant_model_config(self, tenant_id: str) -> TenantModelConfigORM | None:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return None
        with self._lock, self._session_factory() as db:
            return db.get(TenantModelConfigORM, clean_tid)

    def decrypt_tenant_model_api_key(
        self,
        tenant_id: str,
        *,
        master_key: str | bytes | None = None,
        master_key_env: str | None = None,
    ) -> str | None:
        row = self.get_tenant_model_config(tenant_id)
        if row is None or not row.api_key_ciphertext or not row.api_key_nonce:
            return None
        eff_key = master_key if master_key is not None else self._vault_master_key
        eff_env = master_key_env or self._vault_master_key_env
        return decrypt_aes_gcm_text(
            row.api_key_ciphertext,
            row.api_key_nonce,
            master_key=eff_key,
            master_key_env=eff_env,
            aad=_model_config_aad(tenant_id),
        )

    def upsert_tenant_model_config(
        self,
        *,
        tenant_id: str,
        enabled: bool = True,
        preferred_channel_env: str | None = None,
        text_model: str | None = None,
        vision_model: str | None = None,
        model_source: str | None = None,
        require_byok_vision: bool = False,
        custom_base_url: str | None = None,
        api_key: str | None = None,
        api_key_action: Literal["keep", "set", "clear"] = "keep",
        default_tier: str | None = None,
        default_max_steps: int | None = None,
        default_max_vision_calls: int | None = None,
        default_max_total_tokens: int | None = None,
        default_max_cost_rmb: Decimal | str | None = None,
        tenant_price_in_per_1k: Decimal | str | None = None,
        tenant_price_out_per_1k: Decimal | str | None = None,
        tenant_price_in_per_1m: Decimal | str | None = None,
        tenant_price_out_per_1m: Decimal | str | None = None,
        updated_by: str = "",
        master_key: str | bytes | None = None,
        master_key_env: str | None = None,
        now: datetime | None = None,
    ) -> TenantModelConfigORM:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            raise ValueError("tenant_id 不能为空")
        now_iso = _ensure_utc(now).isoformat()
        eff_key = master_key if master_key is not None else self._vault_master_key
        eff_env = master_key_env or self._vault_master_key_env
        price_in_1m_fmt, price_in_1k_fmt = _resolve_stored_price_pair(
            per_1m=tenant_price_in_per_1m,
            per_1k=tenant_price_in_per_1k,
        )
        price_out_1m_fmt, price_out_1k_fmt = _resolve_stored_price_pair(
            per_1m=tenant_price_out_per_1m,
            per_1k=tenant_price_out_per_1k,
        )

        enc_ct: str | None = None
        enc_nonce: str | None = None
        masked: str | None = None
        if api_key_action == "set":
            clean_secret = str(api_key or "").strip()
            if not clean_secret:
                raise ValueError("api_key_action='set' 时 api_key 不能为空")
            enc_ct, enc_nonce = encrypt_aes_gcm_text(
                clean_secret,
                master_key=eff_key,
                master_key_env=eff_env,
                aad=_model_config_aad(clean_tid),
            )
            masked = mask_api_key(clean_secret)

        with self._lock, self._session_factory() as db:
            row = db.get(TenantModelConfigORM, clean_tid)
            if row is None:
                row = TenantModelConfigORM(
                    tenant_id=clean_tid,
                    enabled=bool(enabled),
                    preferred_channel_env=preferred_channel_env,
                    text_model=text_model,
                    vision_model=vision_model,
                    model_source=model_source,
                    require_byok_vision=bool(require_byok_vision),
                    custom_base_url=custom_base_url,
                    api_key_ciphertext=enc_ct if api_key_action == "set" else None,
                    api_key_nonce=enc_nonce if api_key_action == "set" else None,
                    api_key_masked=masked if api_key_action == "set" else None,
                    default_tier=default_tier,
                    default_max_steps=default_max_steps,
                    default_max_vision_calls=default_max_vision_calls,
                    default_max_total_tokens=default_max_total_tokens,
                    default_max_cost_rmb=_format_decimal_4dp(default_max_cost_rmb),
                    tenant_price_in_per_1k=price_in_1k_fmt,
                    tenant_price_out_per_1k=price_out_1k_fmt,
                    tenant_price_in_per_1m=price_in_1m_fmt,
                    tenant_price_out_per_1m=price_out_1m_fmt,
                    updated_by=updated_by.strip(),
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(row)
            else:
                row.enabled = bool(enabled)
                row.preferred_channel_env = preferred_channel_env
                row.text_model = text_model
                row.vision_model = vision_model
                row.model_source = model_source
                row.require_byok_vision = bool(require_byok_vision)
                row.custom_base_url = custom_base_url
                if api_key_action == "set":
                    row.api_key_ciphertext = enc_ct
                    row.api_key_nonce = enc_nonce
                    row.api_key_masked = masked
                elif api_key_action == "clear":
                    row.api_key_ciphertext = None
                    row.api_key_nonce = None
                    row.api_key_masked = None
                row.default_tier = default_tier
                row.default_max_steps = default_max_steps
                row.default_max_vision_calls = default_max_vision_calls
                row.default_max_total_tokens = default_max_total_tokens
                row.default_max_cost_rmb = _format_decimal_4dp(default_max_cost_rmb)
                row.tenant_price_in_per_1k = price_in_1k_fmt
                row.tenant_price_out_per_1k = price_out_1k_fmt
                row.tenant_price_in_per_1m = price_in_1m_fmt
                row.tenant_price_out_per_1m = price_out_1m_fmt
                row.updated_by = updated_by.strip()
                row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def delete_tenant_model_config(self, tenant_id: str) -> bool:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return False
        with self._lock, self._session_factory() as db:
            row = db.get(TenantModelConfigORM, clean_tid)
            if row is None:
                return False
            db.delete(row)
            db.commit()
            return True

    def get_user_model_config(self, tenant_id: str, user_id: str) -> UserModelConfigORM | None:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        if not clean_tid or not clean_uid:
            return None
        with self._lock, self._session_factory() as db:
            return db.get(UserModelConfigORM, (clean_tid, clean_uid))

    def list_user_model_configs(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[UserModelConfigORM]]:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return 0, []
        with self._lock, self._session_factory() as db:
            total = int(
                db.scalar(
                    select(func.count())
                    .select_from(UserModelConfigORM)
                    .where(UserModelConfigORM.tenant_id == clean_tid)
                )
                or 0
            )
            rows = list(
                db.scalars(
                    select(UserModelConfigORM)
                    .where(UserModelConfigORM.tenant_id == clean_tid)
                    .order_by(UserModelConfigORM.user_id.asc())
                    .limit(max(1, int(limit)))
                    .offset(max(0, int(offset)))
                ).all()
            )
            return total, rows

    def decrypt_user_model_api_key(
        self,
        tenant_id: str,
        user_id: str,
        *,
        master_key: str | bytes | None = None,
        master_key_env: str | None = None,
    ) -> str | None:
        row = self.get_user_model_config(tenant_id, user_id)
        if row is None or not row.api_key_ciphertext or not row.api_key_nonce:
            return None
        eff_key = master_key if master_key is not None else self._vault_master_key
        eff_env = master_key_env or self._vault_master_key_env
        return decrypt_aes_gcm_text(
            row.api_key_ciphertext,
            row.api_key_nonce,
            master_key=eff_key,
            master_key_env=eff_env,
            aad=_user_model_config_aad(tenant_id, user_id),
        )

    def upsert_user_model_config(
        self,
        *,
        tenant_id: str,
        user_id: str,
        enabled: bool = True,
        preferred_channel_env: str | None = None,
        text_model: str | None = None,
        vision_model: str | None = None,
        model_source: str | None = None,
        require_byok_vision: bool = False,
        custom_base_url: str | None = None,
        api_key: str | None = None,
        api_key_action: Literal["keep", "set", "clear"] = "keep",
        default_tier: str | None = None,
        default_max_steps: int | None = None,
        default_max_vision_calls: int | None = None,
        default_max_total_tokens: int | None = None,
        default_max_cost_rmb: Decimal | str | None = None,
        tenant_price_in_per_1k: Decimal | str | None = None,
        tenant_price_out_per_1k: Decimal | str | None = None,
        tenant_price_in_per_1m: Decimal | str | None = None,
        tenant_price_out_per_1m: Decimal | str | None = None,
        preserve_prices: bool = False,
        updated_by: str = "",
        master_key: str | bytes | None = None,
        master_key_env: str | None = None,
        now: datetime | None = None,
    ) -> UserModelConfigORM:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        if not clean_tid or not clean_uid:
            raise ValueError("tenant_id 与 user_id 不能为空")
        now_iso = _ensure_utc(now).isoformat()
        eff_key = master_key if master_key is not None else self._vault_master_key
        eff_env = master_key_env or self._vault_master_key_env
        price_in_1m_fmt, price_in_1k_fmt = _resolve_stored_price_pair(
            per_1m=tenant_price_in_per_1m,
            per_1k=tenant_price_in_per_1k,
        )
        price_out_1m_fmt, price_out_1k_fmt = _resolve_stored_price_pair(
            per_1m=tenant_price_out_per_1m,
            per_1k=tenant_price_out_per_1k,
        )

        enc_ct: str | None = None
        enc_nonce: str | None = None
        masked: str | None = None
        if api_key_action == "set":
            clean_secret = str(api_key or "").strip()
            if not clean_secret:
                raise ValueError("api_key_action='set' 时 api_key 不能为空")
            enc_ct, enc_nonce = encrypt_aes_gcm_text(
                clean_secret,
                master_key=eff_key,
                master_key_env=eff_env,
                aad=_user_model_config_aad(clean_tid, clean_uid),
            )
            masked = mask_api_key(clean_secret)

        with self._lock, self._session_factory() as db:
            row = db.get(UserModelConfigORM, (clean_tid, clean_uid))
            if row is None:
                row = UserModelConfigORM(
                    tenant_id=clean_tid,
                    user_id=clean_uid,
                    enabled=bool(enabled),
                    preferred_channel_env=preferred_channel_env,
                    text_model=text_model,
                    vision_model=vision_model,
                    model_source=model_source,
                    require_byok_vision=bool(require_byok_vision),
                    custom_base_url=custom_base_url,
                    api_key_ciphertext=enc_ct if api_key_action == "set" else None,
                    api_key_nonce=enc_nonce if api_key_action == "set" else None,
                    api_key_masked=masked if api_key_action == "set" else None,
                    default_tier=default_tier,
                    default_max_steps=default_max_steps,
                    default_max_vision_calls=default_max_vision_calls,
                    default_max_total_tokens=default_max_total_tokens,
                    default_max_cost_rmb=_format_decimal_4dp(default_max_cost_rmb),
                    tenant_price_in_per_1k=(None if preserve_prices else price_in_1k_fmt),
                    tenant_price_out_per_1k=(None if preserve_prices else price_out_1k_fmt),
                    tenant_price_in_per_1m=(None if preserve_prices else price_in_1m_fmt),
                    tenant_price_out_per_1m=(None if preserve_prices else price_out_1m_fmt),
                    updated_by=updated_by.strip(),
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(row)
            else:
                row.enabled = bool(enabled)
                row.preferred_channel_env = preferred_channel_env
                row.text_model = text_model
                row.vision_model = vision_model
                row.model_source = model_source
                row.require_byok_vision = bool(require_byok_vision)
                row.custom_base_url = custom_base_url
                if api_key_action == "set":
                    row.api_key_ciphertext = enc_ct
                    row.api_key_nonce = enc_nonce
                    row.api_key_masked = masked
                elif api_key_action == "clear":
                    row.api_key_ciphertext = None
                    row.api_key_nonce = None
                    row.api_key_masked = None
                row.default_tier = default_tier
                row.default_max_steps = default_max_steps
                row.default_max_vision_calls = default_max_vision_calls
                row.default_max_total_tokens = default_max_total_tokens
                row.default_max_cost_rmb = _format_decimal_4dp(default_max_cost_rmb)
                if not preserve_prices:
                    row.tenant_price_in_per_1k = price_in_1k_fmt
                    row.tenant_price_out_per_1k = price_out_1k_fmt
                    row.tenant_price_in_per_1m = price_in_1m_fmt
                    row.tenant_price_out_per_1m = price_out_1m_fmt
                row.updated_by = updated_by.strip()
                row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def delete_user_model_config(self, tenant_id: str, user_id: str) -> bool:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        if not clean_tid or not clean_uid:
            return False
        with self._lock, self._session_factory() as db:
            row = db.get(UserModelConfigORM, (clean_tid, clean_uid))
            if row is None:
                return False
            db.delete(row)
            db.commit()
            return True
