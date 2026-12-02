# -*- coding: utf-8 -*-
"""W03 · 企业凭证隔离保险柜（AES-256-GCM 按字段分行加密 + 电子授权委托链 SQLAlchemy ORM）。"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import os
from pathlib import Path
import secrets
import string
import threading
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Boolean, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from core.db_engine import (
    PgNumericDecimalStr,
    PgTimestamptzIsoStr,
    create_db_engine,
    ensure_schema_exists,
)
from core.domain_allowlist import DomainAllowlistGuard, DomainNotAllowedError
from core.settings import AppSettings

_CENT = Decimal("0.01")


def is_vault_role_allowed(actor_role: str, allowed_roles: Iterable[str]) -> bool:
    """支持两角色与历史四角色兼容映射：OPERATOR -> USER、SCRIPT_ADMIN -> ADMIN。"""
    clean_actor = str(actor_role or "").strip()
    role_set = {str(r).strip() for r in allowed_roles if str(r).strip()}
    if clean_actor in role_set:
        return True
    if clean_actor == "USER" and "OPERATOR" in role_set:
        return True
    if clean_actor == "ADMIN" and "SCRIPT_ADMIN" in role_set:
        return True
    return False


class VaultConfigurationError(ValueError):
    """主密钥缺失、长度非法或保险柜配置错误时抛出（绝不回显密钥内容）。"""


class VaultAuthorizationError(PermissionError):
    """授权记录缺失、已吊销、过期、角色越权或目标 URL 未命中授权范围时抛出。"""


class VaultIntegrityError(RuntimeError):
    """密文损坏、被篡改、跨字段/跨凭证替换或 AAD 校验失败时抛出。"""


@dataclass(frozen=True)
class AuthorizationSpec:
    authorization_id: str
    grantor_name: str
    grantee_role: str
    allowlist_profile_id: str
    allowed_actions: tuple[str, ...]
    max_single_amount_yuan: Decimal | None
    valid_from: datetime
    valid_until: datetime
    revoked: bool
    created_at: datetime


@dataclass(frozen=True)
class VaultCredentialSummary:
    credential_id: str
    display_name: str
    allowlist_profile_id: str
    authorization_id: str
    login_url_pattern: str
    allowed_roles: tuple[str, ...]
    field_names: tuple[str, ...]
    placeholders: dict[str, str]
    created_at: str
    updated_at: str
    revoked: bool = False


@dataclass(frozen=True)
class VaultAuditEntry:
    audit_id: str
    timestamp_iso: str
    task_id: str
    actor_role: str
    credential_id: str
    authorization_id: str
    target_url: str
    action: str
    outcome: str
    reason: str


class _Base(DeclarativeBase):
    pass


class AuthorizationRecordModel(_Base):
    __tablename__ = "authorization_records"
    __table_args__ = {"schema": "vault"}

    authorization_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    grantor_name: Mapped[str] = mapped_column(String(128), nullable=False)
    grantee_role: Mapped[str] = mapped_column(String(64), nullable=False)
    allowlist_profile_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    allowed_actions_json: Mapped[str] = mapped_column(Text, nullable=False)
    max_single_amount_yuan: Mapped[str | None] = mapped_column(PgNumericDecimalStr(scale=2), nullable=True)
    valid_from_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    valid_until_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class VaultCredentialModel(_Base):
    __tablename__ = "vault_credentials"
    __table_args__ = {"schema": "vault"}

    credential_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    allowlist_profile_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    authorization_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vault.authorization_records.authorization_id"), nullable=False, index=True
    )
    login_url_pattern: Mapped[str] = mapped_column(String(256), nullable=False)
    allowed_roles_json: Mapped[str] = mapped_column(Text, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)

    secret_fields: Mapped[list["VaultSecretFieldModel"]] = relationship(
        back_populates="credential", cascade="all, delete-orphan", lazy="selectin"
    )


class VaultSecretFieldModel(_Base):
    __tablename__ = "vault_secret_fields"
    __table_args__ = (
        UniqueConstraint("credential_id", "field_name", name="uq_cred_field"),
        {"schema": "vault"},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    credential_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vault.vault_credentials.credential_id", ondelete="CASCADE"), nullable=False, index=True
    )
    field_name: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)

    credential: Mapped[VaultCredentialModel] = relationship(back_populates="secret_fields")


class VaultAccessAuditModel(_Base):
    __tablename__ = "vault_access_audit"
    __table_args__ = {"schema": "vault"}

    audit_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(64), nullable=False)
    credential_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    authorization_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)


def _ensure_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _decode_master_key(raw: str | bytes | None, env_name: str) -> bytes:
    if raw is None:
        env_val = os.environ.get(env_name, "").strip()
        if not env_val:
            raise VaultConfigurationError(f"Vault master key missing in argument and env {env_name!r}")
        raw = env_val

    if isinstance(raw, bytes):
        key_bytes = raw
    else:
        text = raw.strip()
        if not text:
            raise VaultConfigurationError(f"Vault master key is empty for env {env_name!r}")
        if len(text) == 64 and all(ch in string.hexdigits for ch in text):
            key_bytes = bytes.fromhex(text)
        else:
            padded = text + ("=" * ((4 - len(text) % 4) % 4))
            try:
                key_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            except Exception:
                try:
                    key_bytes = bytes.fromhex(text)
                except ValueError:
                    raise VaultConfigurationError(
                        "Vault master key must be 32-byte urlsafe base64 or 64-char hex"
                    ) from None

    if len(key_bytes) != 32:
        raise VaultConfigurationError(f"Vault master key must decode to exact 32 bytes (AES-256), got {len(key_bytes)}")
    return key_bytes


def decode_vault_master_key(
    raw: str | bytes | None = None,
    env_name: str = "VAULT_MASTER_KEY",
) -> bytes:
    """解码并校验 32 字节（AES-256）主密钥（供 Vault 与租户模型凭证表共享）。"""
    return _decode_master_key(raw, env_name)


def encrypt_aes_gcm_text(
    plaintext: str,
    *,
    master_key: str | bytes | None = None,
    master_key_env: str = "VAULT_MASTER_KEY",
    aad: bytes,
) -> tuple[str, str]:
    """使用 AES-256-GCM 加密文本并绑定 AAD，返回 (ciphertext_b64, nonce_b64)。"""
    key_bytes = decode_vault_master_key(master_key, master_key_env)
    nonce = os.urandom(12)
    ct = AESGCM(key_bytes).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return (
        base64.b64encode(ct).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_aes_gcm_text(
    ciphertext_b64: str,
    nonce_b64: str,
    *,
    master_key: str | bytes | None = None,
    master_key_env: str = "VAULT_MASTER_KEY",
    aad: bytes,
) -> str:
    """使用 AES-256-GCM 解密并校验 AAD，篡改或跨上下文替换抛 VaultIntegrityError。"""
    key_bytes = decode_vault_master_key(master_key, master_key_env)
    try:
        ct = base64.b64decode(ciphertext_b64.encode("ascii"), validate=True)
        nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
        if len(nonce) != 12:
            raise ValueError("Invalid AES-GCM nonce length")
        raw = AESGCM(key_bytes).decrypt(nonce, ct, aad)
        return raw.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise VaultIntegrityError(
            f"AES-256-GCM integrity verification failed: {type(exc).__name__}"
        ) from None


def mask_api_key(raw_key: str | None) -> str | None:
    """仅保留末 4 位脱敏掩码（长度不足 8 时统一返回 ****），绝不回显前缀或原文。"""
    if raw_key is None:
        return None
    clean = str(raw_key).strip()
    if not clean:
        return None
    if len(clean) >= 8:
        return f"****{clean[-4:]}"
    return "****"


def _build_aad(credential_id: str, allowlist_profile_id: str, field_name: str) -> bytes:
    return f"weboperon-vault-v1|{credential_id}|{allowlist_profile_id}|{field_name}".encode("utf-8")


def _quant_max_amount(val: Decimal | str | None) -> str | None:
    if val is None:
        return None
    try:
        dec = val if isinstance(val, Decimal) else Decimal(str(val).strip())
    except InvalidOperation:
        raise ValueError(f"Invalid max_single_amount_yuan: {val!r}") from None
    if not dec.is_finite() or dec <= Decimal("0"):
        raise ValueError("max_single_amount_yuan must be positive")
    return f"{dec.quantize(_CENT, rounding=ROUND_HALF_UP):.2f}"


def _match_login_url(pattern: str, target_url: str) -> bool:
    clean_pat = (pattern or "").strip()
    if not clean_pat or clean_pat == "*":
        return True
    parsed = urlsplit(target_url)
    if clean_pat.startswith("/"):
        return (parsed.path or "/").startswith(clean_pat)
    return target_url.startswith(clean_pat)


class CredentialVault:
    """企业级凭证隔离保险柜：按字段独立 AES-256-GCM 加密 + 电子授权委托链校验 + 零明文审计。"""

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        master_key: str | bytes | None = None,
        key_id: str = "k1",
        master_key_env: str = "VAULT_MASTER_KEY",
        database_url: str | None = None,
        settings: AppSettings | None = None,
    ) -> None:
        self._lock = threading.Lock()
        eff_db_path = Path(db_path) if db_path is not None else Path(
            (settings or AppSettings.from_env()).vault_db_path
        )
        self.db_path = eff_db_path
        key_bytes = _decode_master_key(master_key, master_key_env)
        self._aead = AESGCM(key_bytes)
        self._key_id = key_id.strip() or "k1"
        self._engine = create_db_engine(
            database_url=database_url,
            sqlite_path=eff_db_path,
            settings=settings,
            enable_sqlite_wal=False,
        )
        ensure_schema_exists(self._engine, "vault")
        _Base.metadata.create_all(self._engine)
        self._ensure_w19_columns()
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False, future=True)

    def _ensure_w19_columns(self) -> None:
        with self._lock, self._engine.begin() as conn:
            if conn.dialect.name == "sqlite":
                cols = {
                    str(r[1])
                    for r in conn.execute(text("PRAGMA table_info(vault_credentials)")).fetchall()
                }
                if "revoked" not in cols:
                    conn.execute(
                        text("ALTER TABLE vault_credentials ADD COLUMN revoked BOOLEAN NOT NULL DEFAULT 0")
                    )
            else:
                conn.execute(
                    text("ALTER TABLE vault.vault_credentials ADD COLUMN IF NOT EXISTS revoked BOOLEAN NOT NULL DEFAULT FALSE")
                )

    @staticmethod
    def generate_master_key() -> str:
        """生成 256-bit（32 字节）URL-safe Base64 主密钥。"""
        return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")

    def close(self) -> None:
        self._engine.dispose()

    def _encrypt_field(
        self,
        *,
        credential_id: str,
        allowlist_profile_id: str,
        field_name: str,
        plaintext: str,
        aead: AESGCM | None = None,
    ) -> tuple[bytes, bytes]:
        cipher = aead or self._aead
        nonce = os.urandom(12)
        aad = _build_aad(credential_id, allowlist_profile_id, field_name)
        ct = cipher.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return nonce, ct

    def _decrypt_field(
        self,
        *,
        credential_id: str,
        allowlist_profile_id: str,
        field_name: str,
        nonce: bytes,
        ciphertext: bytes,
        aead: AESGCM | None = None,
    ) -> str:
        cipher = aead or self._aead
        aad = _build_aad(credential_id, allowlist_profile_id, field_name)
        try:
            raw = cipher.decrypt(bytes(nonce), bytes(ciphertext), aad)
            return raw.decode("utf-8")
        except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
            raise VaultIntegrityError(
                f"Credential vault integrity check failed for {credential_id}.{field_name}: {type(exc).__name__}"
            ) from None

    def _append_audit(
        self,
        db: Session,
        *,
        task_id: str,
        actor_role: str,
        credential_id: str,
        authorization_id: str,
        target_url: str,
        action: str,
        outcome: str,
        reason: str,
        now_dt: datetime | None = None,
    ) -> None:
        ts = _ensure_aware(now_dt) if now_dt is not None else datetime.now(timezone.utc)
        db.add(
            VaultAccessAuditModel(
                audit_id=f"aud_{secrets.token_hex(12)}",
                timestamp_iso=ts.isoformat(),
                task_id=task_id,
                actor_role=actor_role,
                credential_id=credential_id,
                authorization_id=authorization_id,
                target_url=target_url,
                action=action,
                outcome=outcome,
                reason=reason,
            )
        )

    @staticmethod
    def _to_auth_spec(row: AuthorizationRecordModel) -> AuthorizationSpec:
        return AuthorizationSpec(
            authorization_id=row.authorization_id,
            grantor_name=row.grantor_name,
            grantee_role=row.grantee_role,
            allowlist_profile_id=row.allowlist_profile_id,
            allowed_actions=tuple(json.loads(row.allowed_actions_json)),
            max_single_amount_yuan=Decimal(row.max_single_amount_yuan) if row.max_single_amount_yuan else None,
            valid_from=_ensure_aware(datetime.fromisoformat(row.valid_from_iso)),
            valid_until=_ensure_aware(datetime.fromisoformat(row.valid_until_iso)),
            revoked=bool(row.revoked),
            created_at=_ensure_aware(datetime.fromisoformat(row.created_at_iso)),
        )

    @staticmethod
    def _to_cred_summary(row: VaultCredentialModel) -> VaultCredentialSummary:
        field_names = tuple(sorted(f.field_name for f in row.secret_fields))
        placeholders = {fn: f"{{{{vault.{row.credential_id}.{fn}}}}}" for fn in field_names}
        return VaultCredentialSummary(
            credential_id=row.credential_id,
            display_name=row.display_name,
            allowlist_profile_id=row.allowlist_profile_id,
            authorization_id=row.authorization_id,
            login_url_pattern=row.login_url_pattern,
            allowed_roles=tuple(json.loads(row.allowed_roles_json)),
            field_names=field_names,
            placeholders=placeholders,
            created_at=row.created_at_iso,
            updated_at=row.updated_at_iso,
            revoked=bool(row.revoked),
        )

    def register_authorization(
        self,
        *,
        authorization_id: str,
        grantor_name: str,
        grantee_role: str,
        allowlist_profile_id: str,
        valid_from: datetime,
        valid_until: datetime,
        allowed_actions: Sequence[str] = ("login", "declare"),
        max_single_amount_yuan: Decimal | str | None = None,
        now: datetime | None = None,
    ) -> AuthorizationSpec:
        vf = _ensure_aware(valid_from)
        vu = _ensure_aware(valid_until)
        if vu <= vf:
            raise ValueError("valid_until must be later than valid_from")
        amt_str = _quant_max_amount(max_single_amount_yuan)
        now_dt = _ensure_aware(now) if now is not None else datetime.now(timezone.utc)

        with self._lock, self._session_factory() as db:
            if db.get(AuthorizationRecordModel, authorization_id) is not None:
                raise ValueError(f"Authorization {authorization_id!r} already exists")
            row = AuthorizationRecordModel(
                authorization_id=authorization_id,
                grantor_name=grantor_name.strip(),
                grantee_role=grantee_role.strip(),
                allowlist_profile_id=allowlist_profile_id.strip(),
                allowed_actions_json=json.dumps(list(allowed_actions), ensure_ascii=False),
                max_single_amount_yuan=amt_str,
                valid_from_iso=vf.isoformat(),
                valid_until_iso=vu.isoformat(),
                revoked=False,
                created_at_iso=now_dt.isoformat(),
            )
            db.add(row)
            db.commit()
            return self._to_auth_spec(row)

    def has_active_authorization(self, authorization_id: str, *, now: datetime | None = None) -> bool:
        now_dt = _ensure_aware(now) if now is not None else datetime.now(timezone.utc)
        with self._lock, self._session_factory() as db:
            row = db.get(AuthorizationRecordModel, authorization_id)
            if row is None or bool(row.revoked):
                return False
            vf = _ensure_aware(datetime.fromisoformat(row.valid_from_iso))
            vu = _ensure_aware(datetime.fromisoformat(row.valid_until_iso))
            return vf <= now_dt <= vu

    def revoke_authorization(self, authorization_id: str, *, actor_role: str = "ADMIN") -> None:
        with self._lock, self._session_factory() as db:
            row = db.get(AuthorizationRecordModel, authorization_id)
            if row is None:
                raise KeyError(f"Unknown authorization {authorization_id!r}")
            row.revoked = True
            self._append_audit(
                db,
                task_id="admin-revoke",
                actor_role=actor_role,
                credential_id="*",
                authorization_id=authorization_id,
                target_url="",
                action="revoke_authorization",
                outcome="success",
                reason="Authorization revoked by administrator",
            )
            db.commit()

    def store_credential(
        self,
        *,
        credential_id: str,
        display_name: str,
        allowlist_profile_id: str,
        authorization_id: str,
        login_url_pattern: str,
        username: str,
        password: str,
        extra_fields: Mapping[str, str] | None = None,
        allowed_roles: Sequence[str] = ("USER", "ADMIN"),
        actor_role: str = "ADMIN",
        task_id: str = "admin-store",
    ) -> VaultCredentialSummary:
        if not username or not password:
            raise ValueError("username and password must be non-empty")
        now_iso = datetime.now(timezone.utc).isoformat()
        all_fields: dict[str, str] = {"username": username, "password": password}
        if extra_fields:
            for k, v in extra_fields.items():
                all_fields[str(k)] = str(v)

        with self._lock, self._session_factory() as db:
            auth = db.get(AuthorizationRecordModel, authorization_id)
            if auth is None:
                raise VaultAuthorizationError(f"Authorization {authorization_id!r} not found")
            if auth.allowlist_profile_id != allowlist_profile_id:
                raise VaultAuthorizationError(
                    f"Profile mismatch between credential ({allowlist_profile_id!r}) and authorization ({auth.allowlist_profile_id!r})"
                )
            if db.get(VaultCredentialModel, credential_id) is not None:
                raise ValueError(f"Credential {credential_id!r} already exists")

            cred = VaultCredentialModel(
                credential_id=credential_id,
                display_name=display_name.strip(),
                allowlist_profile_id=allowlist_profile_id.strip(),
                authorization_id=authorization_id,
                login_url_pattern=login_url_pattern.strip(),
                allowed_roles_json=json.dumps(list(allowed_roles), ensure_ascii=False),
                created_at_iso=now_iso,
                updated_at_iso=now_iso,
            )
            for fname, fval in all_fields.items():
                nonce, ct = self._encrypt_field(
                    credential_id=credential_id,
                    allowlist_profile_id=allowlist_profile_id,
                    field_name=fname,
                    plaintext=fval,
                )
                cred.secret_fields.append(
                    VaultSecretFieldModel(
                        credential_id=credential_id,
                        field_name=fname,
                        ciphertext=ct,
                        nonce=nonce,
                        key_id=self._key_id,
                        updated_at_iso=now_iso,
                    )
                )
            db.add(cred)
            self._append_audit(
                db,
                task_id=task_id,
                actor_role=actor_role,
                credential_id=credential_id,
                authorization_id=authorization_id,
                target_url=login_url_pattern,
                action="create",
                outcome="success",
                reason=f"Stored encrypted fields: {sorted(all_fields.keys())}",
            )
            db.commit()
            db.refresh(cred)
            return self._to_cred_summary(cred)

    def rotate_credential(
        self,
        credential_id: str,
        *,
        username: str | None = None,
        password: str | None = None,
        extra_fields: Mapping[str, str] | None = None,
        actor_role: str = "ADMIN",
        task_id: str = "admin-rotate",
    ) -> VaultCredentialSummary:
        updates: dict[str, str] = {}
        if username is not None:
            updates["username"] = username
        if password is not None:
            updates["password"] = password
        if extra_fields:
            for k, v in extra_fields.items():
                updates[str(k)] = str(v)
        if not updates:
            raise ValueError("No fields provided for rotation")

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                raise KeyError(f"Unknown credential {credential_id!r}")
            if bool(cred.revoked):
                raise ValueError(f"Credential {credential_id!r} has been revoked")
            existing_by_name = {f.field_name: f for f in cred.secret_fields}
            for fname, fval in updates.items():
                nonce, ct = self._encrypt_field(
                    credential_id=credential_id,
                    allowlist_profile_id=cred.allowlist_profile_id,
                    field_name=fname,
                    plaintext=fval,
                )
                if fname in existing_by_name:
                    row = existing_by_name[fname]
                    row.nonce = nonce
                    row.ciphertext = ct
                    row.key_id = self._key_id
                    row.updated_at_iso = now_iso
                else:
                    cred.secret_fields.append(
                        VaultSecretFieldModel(
                            credential_id=credential_id,
                            field_name=fname,
                            ciphertext=ct,
                            nonce=nonce,
                            key_id=self._key_id,
                            updated_at_iso=now_iso,
                        )
                    )
            cred.updated_at_iso = now_iso
            self._append_audit(
                db,
                task_id=task_id,
                actor_role=actor_role,
                credential_id=credential_id,
                authorization_id=cred.authorization_id,
                target_url=cred.login_url_pattern,
                action="rotate",
                outcome="success",
                reason=f"Rotated encrypted fields: {sorted(updates.keys())}",
            )
            db.commit()
            db.refresh(cred)
            return self._to_cred_summary(cred)

    def rewrap_all_secrets(
        self,
        new_master_key: str | bytes,
        *,
        new_key_id: str,
        actor_role: str = "ADMIN",
        task_id: str = "admin-rewrap",
    ) -> int:
        """主密钥轮换：在单事务内解密全部字段并用新主密钥与新 nonce 重加密落盘。"""
        new_key_bytes = _decode_master_key(new_master_key, "NEW_VAULT_MASTER_KEY")
        new_aead = AESGCM(new_key_bytes)
        clean_key_id = new_key_id.strip() or "k2"
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._lock, self._session_factory() as db:
            creds = list(db.scalars(select(VaultCredentialModel)).all())
            rewrapped = 0
            for cred in creds:
                for sf in cred.secret_fields:
                    pt = self._decrypt_field(
                        credential_id=cred.credential_id,
                        allowlist_profile_id=cred.allowlist_profile_id,
                        field_name=sf.field_name,
                        nonce=sf.nonce,
                        ciphertext=sf.ciphertext,
                    )
                    new_nonce, new_ct = self._encrypt_field(
                        credential_id=cred.credential_id,
                        allowlist_profile_id=cred.allowlist_profile_id,
                        field_name=sf.field_name,
                        plaintext=pt,
                        aead=new_aead,
                    )
                    sf.nonce = new_nonce
                    sf.ciphertext = new_ct
                    sf.key_id = clean_key_id
                    sf.updated_at_iso = now_iso
                    del pt
                    rewrapped += 1
            self._append_audit(
                db,
                task_id=task_id,
                actor_role=actor_role,
                credential_id="*",
                authorization_id="*",
                target_url="",
                action="rewrap_master_key",
                outcome="success",
                reason=f"Rewrapped {rewrapped} secret fields to key_id={clean_key_id}",
            )
            db.commit()
            self._aead = new_aead
            self._key_id = clean_key_id
            return rewrapped

    def get_credential_summary(self, credential_id: str) -> VaultCredentialSummary:
        with self._lock, self._session_factory() as db:
            row = db.get(VaultCredentialModel, credential_id)
            if row is None:
                raise KeyError(f"Unknown credential {credential_id!r}")
            return self._to_cred_summary(row)

    def list_credentials(self, profile_id: str | None = None) -> list[VaultCredentialSummary]:
        with self._lock, self._session_factory() as db:
            stmt = select(VaultCredentialModel)
            if profile_id is not None:
                stmt = stmt.where(VaultCredentialModel.allowlist_profile_id == profile_id)
            rows = list(db.scalars(stmt).all())
            return [self._to_cred_summary(r) for r in rows]

    def set_credential_revoked(
        self,
        credential_id: str,
        revoked: bool,
        *,
        actor_role: str = "ADMIN",
        task_id: str = "admin-revoke",
    ) -> VaultCredentialSummary:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                raise KeyError(f"Unknown credential {credential_id!r}")
            cred.revoked = bool(revoked)
            cred.updated_at_iso = now_iso
            self._append_audit(
                db,
                task_id=task_id,
                actor_role=actor_role,
                credential_id=credential_id,
                authorization_id=cred.authorization_id,
                target_url=cred.login_url_pattern,
                action="revoke_credential" if revoked else "restore_credential",
                outcome="success",
                reason="Credential revoked state updated by administrator",
            )
            db.commit()
            db.refresh(cred)
            return self._to_cred_summary(cred)

    def delete_credential(self, credential_id: str) -> bool:
        """审计失败回滚专用：删除未成功审计的托管凭据记录。"""
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                return False
            db.delete(cred)
            db.commit()
            return True

    def snapshot_encrypted_fields(self, credential_id: str) -> tuple[str, list[dict[str, Any]]]:
        """仅抓取密文字节与 nonce 快照（不解密任何明文），供审计失败回滚。"""
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                raise KeyError(f"Unknown credential {credential_id!r}")
            snaps = [
                {
                    "field_name": f.field_name,
                    "ciphertext": bytes(f.ciphertext),
                    "nonce": bytes(f.nonce),
                    "key_id": f.key_id,
                    "updated_at_iso": f.updated_at_iso,
                }
                for f in cred.secret_fields
            ]
            return cred.updated_at_iso, snaps

    def restore_encrypted_fields(
        self,
        credential_id: str,
        *,
        updated_at_iso: str,
        fields: Sequence[Mapping[str, Any]],
    ) -> None:
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                raise KeyError(f"Unknown credential {credential_id!r}")
            cred.secret_fields.clear()
            db.flush()
            for item in fields:
                cred.secret_fields.append(
                    VaultSecretFieldModel(
                        credential_id=credential_id,
                        field_name=str(item["field_name"]),
                        ciphertext=bytes(item["ciphertext"]),
                        nonce=bytes(item["nonce"]),
                        key_id=str(item["key_id"]),
                        updated_at_iso=str(item["updated_at_iso"]),
                    )
                )
            cred.updated_at_iso = updated_at_iso
            db.commit()

    def resolve_secret_for_injection(
        self,
        credential_id: str,
        *,
        field_name: str,
        target_url: str,
        actor_role: str,
        task_id: str,
        allowlist_guard: DomainAllowlistGuard,
        now: datetime | None = None,
    ) -> tuple[str, str]:
        """底层盲填专用受控解密接口：强制四重确定性校核，绝不暴露给 LLM 或前端。"""
        now_dt = _ensure_aware(now) if now is not None else datetime.now(timezone.utc)
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                self._append_audit(
                    db,
                    task_id=task_id,
                    actor_role=actor_role,
                    credential_id=credential_id,
                    authorization_id="",
                    target_url=target_url,
                    action="blind_inject",
                    outcome="denied",
                    reason="Credential not found",
                    now_dt=now_dt,
                )
                db.commit()
                raise VaultAuthorizationError(f"Credential {credential_id!r} not found")

            auth = db.get(AuthorizationRecordModel, cred.authorization_id)
            if auth is None:
                self._append_audit(
                    db,
                    task_id=task_id,
                    actor_role=actor_role,
                    credential_id=credential_id,
                    authorization_id=cred.authorization_id,
                    target_url=target_url,
                    action="blind_inject",
                    outcome="denied",
                    reason="Authorization record missing",
                    now_dt=now_dt,
                )
                db.commit()
                raise VaultAuthorizationError(f"Authorization {cred.authorization_id!r} missing")

            def _deny(msg: str) -> VaultAuthorizationError:
                self._append_audit(
                    db,
                    task_id=task_id,
                    actor_role=actor_role,
                    credential_id=credential_id,
                    authorization_id=auth.authorization_id,
                    target_url=target_url,
                    action="blind_inject",
                    outcome="denied",
                    reason=msg,
                    now_dt=now_dt,
                )
                db.commit()
                return VaultAuthorizationError(msg)

            if bool(cred.revoked):
                raise _deny(f"Credential {credential_id!r} has been revoked")

            if auth.revoked:
                raise _deny(f"Authorization {auth.authorization_id!r} has been revoked")

            vf = _ensure_aware(datetime.fromisoformat(auth.valid_from_iso))
            vu = _ensure_aware(datetime.fromisoformat(auth.valid_until_iso))
            if not (vf <= now_dt <= vu):
                raise _deny(f"Authorization {auth.authorization_id!r} outside validity window")

            allowed_roles = set(json.loads(cred.allowed_roles_json))
            if not is_vault_role_allowed(actor_role, allowed_roles):
                raise _deny(f"Role {actor_role!r} is not permitted for credential {credential_id!r}")

            try:
                allowlist_guard.assert_allowed(
                    target_url,
                    profile_id=cred.allowlist_profile_id,
                    context="navigation",
                    now=now_dt,
                )
            except DomainNotAllowedError as exc:
                raise _deny(f"Target URL blocked by domain allowlist: {exc.decision.reason}") from None

            if not _match_login_url(cred.login_url_pattern, target_url):
                raise _deny(
                    f"Target URL path does not match credential login_url_pattern {cred.login_url_pattern!r}"
                )

            field_row = next((f for f in cred.secret_fields if f.field_name == field_name), None)
            if field_row is None:
                raise _deny(f"Secret field {field_name!r} not found in credential {credential_id!r}")

            plaintext = self._decrypt_field(
                credential_id=cred.credential_id,
                allowlist_profile_id=cred.allowlist_profile_id,
                field_name=field_row.field_name,
                nonce=field_row.nonce,
                ciphertext=field_row.ciphertext,
            )
            self._append_audit(
                db,
                task_id=task_id,
                actor_role=actor_role,
                credential_id=credential_id,
                authorization_id=auth.authorization_id,
                target_url=target_url,
                action="blind_inject",
                outcome="success",
                reason=f"Authorized blind injection for field={field_name}",
                now_dt=now_dt,
            )
            db.commit()
            return plaintext, auth.authorization_id

    def get_forbidden_secrets(self, credential_id: str) -> tuple[str, ...]:
        """返回用于 W01 LLMGateway 防泄检查的进程内秘钥集合（仅过滤 >=4 字符字段）。"""
        with self._lock, self._session_factory() as db:
            cred = db.get(VaultCredentialModel, credential_id)
            if cred is None:
                raise KeyError(f"Unknown credential {credential_id!r}")
            secrets_list: list[str] = []
            for sf in cred.secret_fields:
                pt = self._decrypt_field(
                    credential_id=cred.credential_id,
                    allowlist_profile_id=cred.allowlist_profile_id,
                    field_name=sf.field_name,
                    nonce=sf.nonce,
                    ciphertext=sf.ciphertext,
                )
                if len(pt) >= 4:
                    secrets_list.append(pt)
            return tuple(secrets_list)

    def list_audit_logs(
        self,
        *,
        credential_id: str | None = None,
        task_id: str | None = None,
    ) -> list[VaultAuditEntry]:
        with self._lock, self._session_factory() as db:
            stmt = select(VaultAccessAuditModel).order_by(VaultAccessAuditModel.timestamp_iso.asc())
            if credential_id is not None:
                stmt = stmt.where(VaultAccessAuditModel.credential_id == credential_id)
            if task_id is not None:
                stmt = stmt.where(VaultAccessAuditModel.task_id == task_id)
            rows = list(db.scalars(stmt).all())
            return [
                VaultAuditEntry(
                    audit_id=r.audit_id,
                    timestamp_iso=r.timestamp_iso,
                    task_id=r.task_id,
                    actor_role=r.actor_role,
                    credential_id=r.credential_id,
                    authorization_id=r.authorization_id,
                    target_url=r.target_url,
                    action=r.action,
                    outcome=r.outcome,
                    reason=r.reason,
                )
                for r in rows
            ]
