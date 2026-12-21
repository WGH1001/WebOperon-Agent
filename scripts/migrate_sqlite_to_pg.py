# -*- coding: utf-8 -*-
"""W11 · SQLite 四库（backend/audit/vault/scripts）向 PostgreSQL 16 四 Schema 幂等迁移与对账脚本。"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, ROUND_HALF_UP
import logging
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Sequence

from sqlalchemy import text
from sqlalchemy.engine import Engine

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.auth_store import _AuthBase  # noqa: E402
from backend.models import LEGACY_ROLE_MAP, normalize_role  # noqa: E402
from backend.state_store import _StateBase  # noqa: E402
from core.audit_chain_store import AuditChainStore, Base as _AuditBase, ensure_append_only_triggers  # noqa: E402
from core.credential_vault import CredentialVault, _Base as _VaultBase  # noqa: E402
from core.db_engine import create_db_engine, ensure_schema_exists, is_postgres_url, mask_database_url  # noqa: E402
from core.script_store import DistilledScriptStore, PostgresScriptBackend  # noqa: E402

_LOGGER = logging.getLogger("migrate_sqlite_to_pg")


@dataclass(frozen=True)
class TableMigrationStat:
    schema: str
    table: str
    sqlite_rows: int
    pg_rows_after: int
    inserted_or_planned: int
    skipped_missing_db: bool = False


@dataclass(frozen=True)
class MigrationReport:
    dry_run: bool
    masked_database_url: str
    table_stats: tuple[TableMigrationStat, ...]
    audit_chain_valid: bool | None
    audit_chain_entries: int
    vault_smoke_checked: int
    scripts_verified: int
    warnings: tuple[str, ...]


def _parse_dt_utc(raw: Any) -> datetime | None:
    if raw is None or str(raw).strip() == "":
        return None
    dt = datetime.fromisoformat(str(raw))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_decimal(raw: Any) -> Decimal | None:
    if raw is None or str(raw).strip() == "":
        return None
    return Decimal(str(raw).strip())


def _fmt_price_4dp(value: Any) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    return f"{Decimal(str(value).strip()).quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP):.4f}"


def _price_pair(raw_1m: Any, raw_1k: Any) -> tuple[str | None, str | None]:
    """W32 · 返回 (per_1m, per_1k)；老库缺 *_per_1m 列时由 *_per_1k × 1000 自动回填。"""
    p_1m = _fmt_price_4dp(raw_1m)
    p_1k = _fmt_price_4dp(raw_1k)
    if p_1m is None and p_1k is not None:
        p_1m = _fmt_price_4dp(Decimal(p_1k) * Decimal("1000"))
    if p_1k is None and p_1m is not None:
        p_1k = _fmt_price_4dp(Decimal(p_1m) / Decimal("1000"))
    return p_1m, p_1k


def _resolve_sqlite_db_files(sqlite_dir: Path) -> dict[str, Path]:
    candidates = {
        "backend": (sqlite_dir / "backend" / "backend.db", sqlite_dir / "backend.db"),
        "audit": (sqlite_dir / "audit" / "audit.db", sqlite_dir / "audit.db"),
        "vault": (sqlite_dir / "vault" / "vault.db", sqlite_dir / "vault.db"),
        "scripts": (sqlite_dir / "distilled_scripts" / "scripts.db", sqlite_dir / "scripts.db"),
    }
    resolved: dict[str, Path] = {}
    for key, (primary, alt) in candidates.items():
        if primary.is_file():
            resolved[key] = primary
        elif alt.is_file():
            resolved[key] = alt
    return resolved


def _sqlite_table_rows(db_path: Path, table: str, order_by: str = "") -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
        if exists is None:
            return []
        clause = f" ORDER BY {order_by}" if order_by else ""
        rows = conn.execute(f"SELECT * FROM {table}{clause}").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _norm_migrated_role(raw: Any) -> str:
    clean = str(raw or "").strip()
    if not clean:
        return "USER"
    try:
        return normalize_role(clean)
    except ValueError:
        return clean


def _init_pg_schemas_and_tables(engine: Engine, database_url: str) -> None:
    for schema_name, base in (
        ("backend", _AuthBase),
        ("backend", _StateBase),
        ("audit", _AuditBase),
        ("vault", _VaultBase),
    ):
        ensure_schema_exists(engine, schema_name)
        base.metadata.create_all(engine)
    with engine.begin() as conn:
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
                text(f"ALTER TABLE backend.tenants ADD COLUMN IF NOT EXISTS {col_name} {ddl}")
            )
        for col_name, ddl in (
            ("department_code", "VARCHAR(64)"),
            ("position_code", "VARCHAR(64)"),
        ):
            conn.execute(
                text(f"ALTER TABLE backend.users ADD COLUMN IF NOT EXISTS {col_name} {ddl}")
            )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_allowlist_profiles ADD COLUMN IF NOT EXISTS default_start_url TEXT NOT NULL DEFAULT ''"
            )
        )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS total_tokens INTEGER NOT NULL DEFAULT 0"
            )
        )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS category_code VARCHAR(64)"
            )
        )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS orchestration_mode VARCHAR(24) NOT NULL DEFAULT 'SINGLE'"
            )
        )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS parent_task_id VARCHAR(64)"
            )
        )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS subtask_key VARCHAR(64)"
            )
        )
        conn.execute(
            text(
                "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS depends_on_json TEXT NOT NULL DEFAULT '[]'"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_backend_backend_tasks_parent_task_id ON backend.backend_tasks (parent_task_id)"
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
        for _cfg_tbl in ("tenant_model_configs", "user_model_configs"):
            conn.execute(
                text(
                    f"ALTER TABLE backend.{_cfg_tbl} ADD COLUMN IF NOT EXISTS tenant_price_in_per_1m VARCHAR(32)"
                )
            )
            conn.execute(
                text(
                    f"ALTER TABLE backend.{_cfg_tbl} ADD COLUMN IF NOT EXISTS tenant_price_out_per_1m VARCHAR(32)"
                )
            )
        conn.execute(
            text(
                "ALTER TABLE vault.vault_credentials ADD COLUMN IF NOT EXISTS revoked BOOLEAN NOT NULL DEFAULT FALSE"
            )
        )
    ensure_append_only_triggers(engine)
    pg_script_backend = PostgresScriptBackend(database_url=database_url)
    pg_script_backend.close()


def _pg_count(conn: Any, fq_table: str) -> int:
    return int(conn.execute(text(f"SELECT COUNT(*) FROM {fq_table}")).scalar_one())


def _copy_table_rows(
    conn: Any,
    *,
    schema: str,
    table: str,
    columns: Sequence[str],
    conflict_cols: Sequence[str],
    rows: Sequence[dict[str, Any]],
) -> int:
    if not rows:
        return 0
    fq = f"{schema}.{table}"
    col_sql = ", ".join(columns)
    val_sql = ", ".join(f":{c}" for c in columns)
    conflict_sql = ", ".join(conflict_cols)
    stmt = text(
        f"INSERT INTO {fq} ({col_sql}) VALUES ({val_sql}) ON CONFLICT ({conflict_sql}) DO NOTHING"
    )
    before = _pg_count(conn, fq)
    conn.execute(stmt, list(rows))
    after = _pg_count(conn, fq)
    return max(0, after - before)


def _sync_identity_sequence(conn: Any, fq_table: str) -> None:
    conn.execute(
        text(
            f"""
            SELECT CASE
                WHEN (SELECT MAX(id) FROM {fq_table}) IS NULL
                    THEN setval(pg_get_serial_sequence('{fq_table}', 'id'), 1, false)
                ELSE setval(pg_get_serial_sequence('{fq_table}', 'id'), (SELECT MAX(id) FROM {fq_table}), true)
            END
            """
        )
    )


def migrate_sqlite_to_pg(
    *,
    sqlite_dir: Path | str,
    database_url: str,
    dry_run: bool = False,
    vault_master_key: str | None = None,
    scripts_base_dir: Path | str | None = None,
    truncate_existing: bool = False,
) -> MigrationReport:
    if not is_postgres_url(database_url):
        raise ValueError("Migration target --database-url must be a PostgreSQL URL (postgresql+psycopg://...)")

    root_dir = Path(sqlite_dir)
    found_dbs = _resolve_sqlite_db_files(root_dir)
    warnings: list[str] = []
    masked_dsn = mask_database_url(database_url)

    for logical_name in ("backend", "audit", "vault", "scripts"):
        if logical_name not in found_dbs:
            msg = f"SQLite source database for {logical_name!r} not found under {root_dir}; skipping"
            _LOGGER.warning(msg)
            warnings.append(msg)

    engine = create_db_engine(database_url=database_url)
    try:
        if not dry_run:
            _init_pg_schemas_and_tables(engine, database_url)
            if truncate_existing:
                with engine.begin() as conn:
                    conn.execute(
                        text(
                            """
                            TRUNCATE TABLE
                                backend.tenants, backend.users, backend.stream_tickets,
                                backend.tenant_model_configs, backend.user_model_configs,
                                backend.backend_allowlist_profiles,
                                backend.backend_tasks, backend.backend_approvals,
                                backend.tenant_vault_bindings, backend.frame_task_bindings,
                                backend.backend_authorizations, backend.task_cost_ledgers,
                                backend.batch_jobs, backend.batch_items,
                                backend.http_traffic_logs,
                                backend.user_notifications, backend.tenant_dictionaries,
                                audit.audit_chain_entries,
                                vault.vault_secret_fields, vault.vault_credentials,
                                vault.authorization_records, vault.vault_access_audit,
                                scripts.task_source_traces, scripts.script_versions
                            RESTART IDENTITY CASCADE
                            """
                        )
                    )

        stats: list[TableMigrationStat] = []

        backend_db = found_dbs.get("backend")
        backend_task_rows = _sqlite_table_rows(backend_db, "backend_tasks") if backend_db else []
        task_owner_map: dict[str, str] = {
            str(r["task_id"]): str(r["initiator_id"]).strip()
            for r in backend_task_rows
            if r.get("task_id") and r.get("initiator_id")
        }

        # 1. backend (tables)
        backend_specs: list[tuple[str, Sequence[str], Sequence[str], Any]] = [
            (
                "tenants",
                (
                    "tenant_id", "name", "dual_review_enabled",
                    "dual_review_amount_threshold_yuan", "strict_admin_approval",
                    "strict_allowlist_mode",
                    "allow_user_byok",
                    "free_browse_allow_private_ip",
                    "login_captcha_required", "login_agreement_required",
                    "password_min_length", "password_require_upper",
                    "password_require_lower", "password_require_digit",
                    "password_require_special",
                    "brand_title", "brand_subtitle", "brand_logo_data_url", "brand_theme",
                    "created_at_iso", "updated_at_iso",
                ),
                ("tenant_id",),
                lambda r: {
                    "tenant_id": r["tenant_id"],
                    "name": r["name"],
                    "dual_review_enabled": bool(r["dual_review_enabled"]),
                    "dual_review_amount_threshold_yuan": _parse_decimal(r["dual_review_amount_threshold_yuan"]),
                    "strict_admin_approval": bool(r.get("strict_admin_approval", False)),
                    "strict_allowlist_mode": (
                        bool(r["strict_allowlist_mode"])
                        if r.get("strict_allowlist_mode") is not None
                        else True
                    ),
                    "allow_user_byok": bool(r["allow_user_byok"]) if r.get("allow_user_byok") is not None else True,
                    "free_browse_allow_private_ip": (
                        bool(r["free_browse_allow_private_ip"])
                        if r.get("free_browse_allow_private_ip") is not None
                        else None
                    ),
                    "login_captcha_required": (
                        bool(r["login_captcha_required"])
                        if r.get("login_captcha_required") is not None
                        else None
                    ),
                    "login_agreement_required": (
                        bool(r["login_agreement_required"])
                        if r.get("login_agreement_required") is not None
                        else None
                    ),
                    "password_min_length": int(r.get("password_min_length") or 8),
                    "password_require_upper": bool(r.get("password_require_upper", False)),
                    "password_require_lower": bool(r.get("password_require_lower", False)),
                    "password_require_digit": bool(r.get("password_require_digit", False)),
                    "password_require_special": bool(r.get("password_require_special", False)),
                    "brand_title": str(r.get("brand_title") or ""),
                    "brand_subtitle": str(r.get("brand_subtitle") or ""),
                    "brand_logo_data_url": r.get("brand_logo_data_url"),
                    "brand_theme": str(r.get("brand_theme") or "light"),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "users",
                ("user_id", "tenant_id", "username", "password_hash", "role", "display_name", "department_code", "position_code", "active", "created_at_iso"),
                ("user_id",),
                lambda r: {
                    "user_id": r["user_id"],
                    "tenant_id": r["tenant_id"],
                    "username": r["username"],
                    "password_hash": r["password_hash"],
                    "role": _norm_migrated_role(r["role"]),
                    "display_name": r["display_name"],
                    "department_code": r.get("department_code"),
                    "position_code": r.get("position_code"),
                    "active": bool(r["active"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "stream_tickets",
                ("ticket_sha256", "user_id", "tenant_id", "task_id", "channel", "expires_at_iso", "first_used_at_iso", "use_count", "created_at_iso"),
                ("ticket_sha256",),
                lambda r: {
                    "ticket_sha256": r["ticket_sha256"],
                    "user_id": r["user_id"],
                    "tenant_id": r["tenant_id"],
                    "task_id": r["task_id"],
                    "channel": r["channel"],
                    "expires_at_iso": _parse_dt_utc(r["expires_at_iso"]),
                    "first_used_at_iso": _parse_dt_utc(r["first_used_at_iso"]),
                    "use_count": int(r["use_count"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "backend_tasks",
                (
                    "task_id", "tenant_id", "initiator_id", "initiator_role", "profile_id", "credential_id",
                    "tier", "category_code", "instruction", "status", "circuit_break_reason", "steps_used", "vision_calls_used",
                    "total_tokens", "total_cost_rmb", "amount_columns_json", "quantity_columns_json", "attachment_paths_json",
                    "expected_fields_json", "clarification_questions_json", "receipt_summary_json",
                    "pending_approval_id", "active_session_id", "suspended_since_iso", "error_message",
                    "security_reason", "orchestration_mode", "parent_task_id", "subtask_key", "depends_on_json",
                    "created_at_iso", "updated_at_iso",
                ),
                ("task_id",),
                lambda r: {
                    **r,
                    "category_code": r.get("category_code"),
                    "initiator_role": _norm_migrated_role(r["initiator_role"]),
                    "steps_used": int(r["steps_used"]),
                    "vision_calls_used": int(r["vision_calls_used"]),
                    "total_tokens": int(r.get("total_tokens") or 0),
                    "total_cost_rmb": _parse_decimal(r["total_cost_rmb"]),
                    "orchestration_mode": str(r.get("orchestration_mode") or "SINGLE"),
                    "parent_task_id": r.get("parent_task_id"),
                    "subtask_key": r.get("subtask_key"),
                    "depends_on_json": str(r.get("depends_on_json") or "[]"),
                    "suspended_since_iso": _parse_dt_utc(r["suspended_since_iso"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "backend_approvals",
                (
                    "approval_id", "task_id", "tenant_id", "profile_id", "initiator_id", "initiator_role",
                    "status", "dual_review_required", "approval_stage", "first_approver_id", "first_approver_role",
                    "first_comment", "first_signed_at_iso", "second_approver_id", "second_decision",
                    "second_comment", "second_signed_at_iso", "target_label", "page_url", "target_semantic_json",
                    "challenge_json", "reconciliation_json", "roi_image_base64", "pending_action_json",
                    "reissued_from", "created_at_iso", "expires_at_iso", "updated_at_iso",
                ),
                ("approval_id",),
                lambda r: {
                    **r,
                    "initiator_role": _norm_migrated_role(r["initiator_role"]),
                    "first_approver_role": (
                        _norm_migrated_role(r["first_approver_role"]) if r.get("first_approver_role") else None
                    ),
                    "dual_review_required": bool(r["dual_review_required"]),
                    "first_signed_at_iso": _parse_dt_utc(r["first_signed_at_iso"]),
                    "second_signed_at_iso": _parse_dt_utc(r["second_signed_at_iso"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "expires_at_iso": _parse_dt_utc(r["expires_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "tenant_vault_bindings",
                ("id", "resource_type", "resource_id", "tenant_id", "created_at_iso"),
                ("id",),
                lambda r: {
                    "id": int(r["id"]),
                    "resource_type": r["resource_type"],
                    "resource_id": r["resource_id"],
                    "tenant_id": r["tenant_id"],
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "frame_task_bindings",
                ("frame_id", "task_id", "tenant_id", "frame_rel_path", "created_at_iso"),
                ("frame_id",),
                lambda r: {
                    **r,
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "backend_authorizations",
                (
                    "authorization_id", "tenant_id", "grantor_name", "grantee_role", "allowlist_profile_id",
                    "allowed_actions_json", "max_single_amount_yuan", "valid_from_iso", "valid_until_iso",
                    "revoked", "created_at_iso",
                ),
                ("authorization_id",),
                lambda r: {
                    **r,
                    "grantee_role": _norm_migrated_role(r["grantee_role"]),
                    "max_single_amount_yuan": _parse_decimal(r["max_single_amount_yuan"]),
                    "valid_from_iso": _parse_dt_utc(r["valid_from_iso"]),
                    "valid_until_iso": _parse_dt_utc(r["valid_until_iso"]),
                    "revoked": bool(r["revoked"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "tenant_model_configs",
                (
                    "tenant_id", "enabled", "preferred_channel_env", "text_model", "vision_model",
                    "model_source", "require_byok_vision", "custom_base_url", "api_key_ciphertext",
                    "api_key_nonce", "api_key_masked", "default_tier", "default_max_steps",
                    "default_max_vision_calls", "default_max_total_tokens", "default_max_cost_rmb",
                    "tenant_price_in_per_1m", "tenant_price_out_per_1m",
                    "tenant_price_in_per_1k", "tenant_price_out_per_1k",
                    "updated_by", "created_at_iso", "updated_at_iso",
                ),
                ("tenant_id",),
                lambda r: {
                    "tenant_id": r["tenant_id"],
                    "enabled": bool(r.get("enabled", True)),
                    "preferred_channel_env": r.get("preferred_channel_env"),
                    "text_model": r.get("text_model"),
                    "vision_model": r.get("vision_model"),
                    "model_source": r.get("model_source"),
                    "require_byok_vision": bool(r.get("require_byok_vision", False)),
                    "custom_base_url": r.get("custom_base_url"),
                    "api_key_ciphertext": r.get("api_key_ciphertext"),
                    "api_key_nonce": r.get("api_key_nonce"),
                    "api_key_masked": r.get("api_key_masked"),
                    "default_tier": r.get("default_tier"),
                    "default_max_steps": int(r["default_max_steps"]) if r.get("default_max_steps") is not None else None,
                    "default_max_vision_calls": (
                        int(r["default_max_vision_calls"]) if r.get("default_max_vision_calls") is not None else None
                    ),
                    "default_max_total_tokens": (
                        int(r["default_max_total_tokens"]) if r.get("default_max_total_tokens") is not None else None
                    ),
                    "default_max_cost_rmb": r.get("default_max_cost_rmb"),
                    "tenant_price_in_per_1m": _price_pair(
                        r.get("tenant_price_in_per_1m"), r.get("tenant_price_in_per_1k")
                    )[0],
                    "tenant_price_out_per_1m": _price_pair(
                        r.get("tenant_price_out_per_1m"), r.get("tenant_price_out_per_1k")
                    )[0],
                    "tenant_price_in_per_1k": _price_pair(
                        r.get("tenant_price_in_per_1m"), r.get("tenant_price_in_per_1k")
                    )[1],
                    "tenant_price_out_per_1k": _price_pair(
                        r.get("tenant_price_out_per_1m"), r.get("tenant_price_out_per_1k")
                    )[1],
                    "updated_by": str(r.get("updated_by") or ""),
                    "created_at_iso": str(r["created_at_iso"]),
                    "updated_at_iso": str(r["updated_at_iso"]),
                },
            ),
            (
                "user_model_configs",
                (
                    "tenant_id", "user_id", "enabled", "preferred_channel_env", "text_model", "vision_model",
                    "model_source", "require_byok_vision", "custom_base_url", "api_key_ciphertext",
                    "api_key_nonce", "api_key_masked", "default_tier", "default_max_steps",
                    "default_max_vision_calls", "default_max_total_tokens", "default_max_cost_rmb",
                    "tenant_price_in_per_1m", "tenant_price_out_per_1m",
                    "tenant_price_in_per_1k", "tenant_price_out_per_1k",
                    "updated_by", "created_at_iso", "updated_at_iso",
                ),
                ("tenant_id", "user_id"),
                lambda r: {
                    "tenant_id": r["tenant_id"],
                    "user_id": r["user_id"],
                    "enabled": bool(r.get("enabled", True)),
                    "preferred_channel_env": r.get("preferred_channel_env"),
                    "text_model": r.get("text_model"),
                    "vision_model": r.get("vision_model"),
                    "model_source": r.get("model_source"),
                    "require_byok_vision": bool(r.get("require_byok_vision", False)),
                    "custom_base_url": r.get("custom_base_url"),
                    "api_key_ciphertext": r.get("api_key_ciphertext"),
                    "api_key_nonce": r.get("api_key_nonce"),
                    "api_key_masked": r.get("api_key_masked"),
                    "default_tier": r.get("default_tier"),
                    "default_max_steps": int(r["default_max_steps"]) if r.get("default_max_steps") is not None else None,
                    "default_max_vision_calls": (
                        int(r["default_max_vision_calls"]) if r.get("default_max_vision_calls") is not None else None
                    ),
                    "default_max_total_tokens": (
                        int(r["default_max_total_tokens"]) if r.get("default_max_total_tokens") is not None else None
                    ),
                    "default_max_cost_rmb": r.get("default_max_cost_rmb"),
                    "tenant_price_in_per_1m": _price_pair(
                        r.get("tenant_price_in_per_1m"), r.get("tenant_price_in_per_1k")
                    )[0],
                    "tenant_price_out_per_1m": _price_pair(
                        r.get("tenant_price_out_per_1m"), r.get("tenant_price_out_per_1k")
                    )[0],
                    "tenant_price_in_per_1k": _price_pair(
                        r.get("tenant_price_in_per_1m"), r.get("tenant_price_in_per_1k")
                    )[1],
                    "tenant_price_out_per_1k": _price_pair(
                        r.get("tenant_price_out_per_1m"), r.get("tenant_price_out_per_1k")
                    )[1],
                    "updated_by": str(r.get("updated_by") or ""),
                    "created_at_iso": str(r["created_at_iso"]),
                    "updated_at_iso": str(r["updated_at_iso"]),
                },
            ),
            (
                "backend_allowlist_profiles",
                (
                    "tenant_id", "profile_id", "name", "track", "enabled", "authorization_id",
                    "valid_until", "allowed_hosts_json", "auth_redirect_hosts_json",
                    "path_prefixes_json", "default_start_url", "created_by", "updated_by",
                    "created_at_iso", "updated_at_iso",
                ),
                ("tenant_id", "profile_id"),
                lambda r: {
                    "tenant_id": r["tenant_id"],
                    "profile_id": r["profile_id"],
                    "name": r["name"],
                    "track": r["track"],
                    "enabled": bool(r.get("enabled", True)),
                    "authorization_id": r["authorization_id"],
                    "valid_until": _parse_dt_utc(r["valid_until"]),
                    "allowed_hosts_json": str(r.get("allowed_hosts_json") or "[]"),
                    "auth_redirect_hosts_json": str(r.get("auth_redirect_hosts_json") or "[]"),
                    "path_prefixes_json": str(r.get("path_prefixes_json") or '["/"]'),
                    "default_start_url": str(r.get("default_start_url") or ""),
                    "created_by": str(r.get("created_by") or ""),
                    "updated_by": str(r.get("updated_by") or ""),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "task_cost_ledgers",
                (
                    "task_id", "tenant_id", "model_source", "has_byok_usage",
                    "tenant_cost_rmb", "tenant_cost_status", "vision_route_sources_json",
                    "created_at_iso", "updated_at_iso",
                ),
                ("task_id",),
                lambda r: {
                    "task_id": r["task_id"],
                    "tenant_id": r["tenant_id"],
                    "model_source": str(r.get("model_source") or "CATALOG"),
                    "has_byok_usage": bool(r.get("has_byok_usage", False)),
                    "tenant_cost_rmb": r.get("tenant_cost_rmb"),
                    "tenant_cost_status": str(r.get("tenant_cost_status") or "UNKNOWN"),
                    "vision_route_sources_json": str(r.get("vision_route_sources_json") or "[]"),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "batch_jobs",
                (
                    "batch_id", "tenant_id", "created_by", "created_by_role", "title",
                    "execution_mode", "schedule_mode", "status", "profile_id", "credential_id",
                    "script_id", "script_version", "tier", "start_url", "source_filename",
                    "source_file_format", "source_encoding", "source_sha256", "column_mapping_json",
                    "instruction_template", "instruction_column", "amount_columns_json", "quantity_columns_json",
                    "total_rows", "pending_rows", "running_rows", "suspended_rows", "completed_rows",
                    "failed_rows", "cancelled_rows", "expired_rows", "cancel_requested",
                    "max_cost_rmb", "platform_cost_rmb", "tenant_cost_rmb", "tenant_cost_status",
                    "started_at_iso", "finished_at_iso", "created_at_iso", "updated_at_iso",
                ),
                ("batch_id",),
                lambda r: {
                    **r,
                    "created_by_role": _norm_migrated_role(r["created_by_role"]),
                    "script_version": int(r["script_version"]) if r.get("script_version") is not None else None,
                    "total_rows": int(r.get("total_rows") or 0),
                    "pending_rows": int(r.get("pending_rows") or 0),
                    "running_rows": int(r.get("running_rows") or 0),
                    "suspended_rows": int(r.get("suspended_rows") or 0),
                    "completed_rows": int(r.get("completed_rows") or 0),
                    "failed_rows": int(r.get("failed_rows") or 0),
                    "cancelled_rows": int(r.get("cancelled_rows") or 0),
                    "expired_rows": int(r.get("expired_rows") or 0),
                    "cancel_requested": bool(r.get("cancel_requested", False)),
                    "max_cost_rmb": _parse_decimal(r.get("max_cost_rmb")),
                    "platform_cost_rmb": _parse_decimal(r.get("platform_cost_rmb")),
                    "started_at_iso": _parse_dt_utc(r.get("started_at_iso")),
                    "finished_at_iso": _parse_dt_utc(r.get("finished_at_iso")),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "batch_items",
                (
                    "item_id", "batch_id", "tenant_id", "row_index", "status", "suspended_kind",
                    "task_id", "parked_approval_id", "attempts", "max_retries", "error_retryable",
                    "row_payload_json", "error_code", "error_message", "receipt_summary_json",
                    "platform_cost_rmb", "tenant_cost_rmb", "tenant_cost_status", "is_offpeak_routed",
                    "created_at_iso", "updated_at_iso",
                ),
                ("item_id",),
                lambda r: {
                    **r,
                    "row_index": int(r["row_index"]),
                    "attempts": int(r.get("attempts") or 0),
                    "max_retries": int(r.get("max_retries") if r.get("max_retries") is not None else 2),
                    "error_retryable": bool(r.get("error_retryable", False)),
                    "platform_cost_rmb": _parse_decimal(r.get("platform_cost_rmb")),
                    "is_offpeak_routed": bool(r.get("is_offpeak_routed", False)),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "http_traffic_logs",
                (
                    "log_id", "tenant_id", "user_id", "actor_role", "method", "path",
                    "query_redacted", "status_code", "latency_ms", "client_ip",
                    "request_bytes", "response_bytes", "created_at_iso",
                ),
                ("log_id",),
                lambda r: {
                    "log_id": r["log_id"],
                    "tenant_id": str(r.get("tenant_id") or ""),
                    "user_id": r.get("user_id"),
                    "actor_role": r.get("actor_role"),
                    "method": str(r.get("method") or "GET"),
                    "path": str(r.get("path") or "/"),
                    "query_redacted": str(r.get("query_redacted") or ""),
                    "status_code": int(r["status_code"]),
                    "latency_ms": int(r.get("latency_ms") or 0),
                    "client_ip": str(r.get("client_ip") or ""),
                    "request_bytes": int(r.get("request_bytes") or 0),
                    "response_bytes": int(r.get("response_bytes") or 0),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "user_notifications",
                (
                    "notification_id", "tenant_id", "user_id", "category", "title",
                    "content", "related_type", "related_id", "is_read", "read_at_iso",
                    "created_at_iso",
                ),
                ("notification_id",),
                lambda r: {
                    "notification_id": r["notification_id"],
                    "tenant_id": r["tenant_id"],
                    "user_id": r["user_id"],
                    "category": r["category"],
                    "title": r["title"],
                    "content": str(r.get("content") or ""),
                    "related_type": str(r.get("related_type") or "task"),
                    "related_id": r.get("related_id"),
                    "is_read": bool(r.get("is_read", False)),
                    "read_at_iso": _parse_dt_utc(r.get("read_at_iso")),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "tenant_dictionaries",
                (
                    "dict_id", "tenant_id", "dict_type", "code", "label",
                    "sort_order", "enabled", "created_by", "created_at_iso", "updated_at_iso",
                ),
                ("dict_id",),
                lambda r: {
                    "dict_id": r["dict_id"],
                    "tenant_id": r["tenant_id"],
                    "dict_type": r["dict_type"],
                    "code": r["code"],
                    "label": r["label"],
                    "sort_order": int(r.get("sort_order") or 0),
                    "enabled": bool(r["enabled"]) if r.get("enabled") is not None else True,
                    "created_by": str(r.get("created_by") or ""),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
        ]

        for tbl, cols, conf, mapper in backend_specs:
            src_rows = [mapper(r) for r in _sqlite_table_rows(backend_db, tbl)] if backend_db else []
            if dry_run:
                stats.append(TableMigrationStat("backend", tbl, len(src_rows), 0, len(src_rows), backend_db is None))
            else:
                with engine.begin() as conn:
                    ins = _copy_table_rows(conn, schema="backend", table=tbl, columns=cols, conflict_cols=conf, rows=src_rows)
                    if tbl == "tenant_vault_bindings":
                        _sync_identity_sequence(conn, "backend.tenant_vault_bindings")
                    pg_after = _pg_count(conn, f"backend.{tbl}")
                stats.append(TableMigrationStat("backend", tbl, len(src_rows), pg_after, ins, backend_db is None))

        # 2. audit (1 table)
        audit_db = found_dbs.get("audit")
        audit_raw = _sqlite_table_rows(audit_db, "audit_chain_entries", order_by="seq ASC") if audit_db else []
        audit_rows = [
            {
                "seq": int(r["seq"]),
                "event_id": r["event_id"],
                "task_id": r["task_id"],
                "step_index": int(r["step_index"]),
                "actor_role": r["actor_role"],
                "actor_id": r["actor_id"],
                "event_kind": r["event_kind"],
                "target_url": r["target_url"],
                "payload_json": str(r["payload_json"]),
                "frame_id": r["frame_id"],
                "frame_rel_path": r["frame_rel_path"],
                "frame_sha256": r["frame_sha256"],
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
                "created_at": str(r["created_at"]),
                "created_at_ts": _parse_dt_utc(r["created_at"]),
            }
            for r in audit_raw
        ]
        if dry_run:
            stats.append(
                TableMigrationStat("audit", "audit_chain_entries", len(audit_rows), 0, len(audit_rows), audit_db is None)
            )
        else:
            with engine.begin() as conn:
                ins = _copy_table_rows(
                    conn,
                    schema="audit",
                    table="audit_chain_entries",
                    columns=(
                        "seq", "event_id", "task_id", "step_index", "actor_role", "actor_id",
                        "event_kind", "target_url", "payload_json", "frame_id", "frame_rel_path",
                        "frame_sha256", "prev_hash", "entry_hash", "created_at", "created_at_ts",
                    ),
                    conflict_cols=("seq",),
                    rows=audit_rows,
                )
                pg_after = _pg_count(conn, "audit.audit_chain_entries")
            stats.append(
                TableMigrationStat("audit", "audit_chain_entries", len(audit_rows), pg_after, ins, audit_db is None)
            )

        # 3. vault (4 tables, strict FK order)
        vault_specs: list[tuple[str, Sequence[str], Sequence[str], Any]] = [
            (
                "authorization_records",
                (
                    "authorization_id", "grantor_name", "grantee_role", "allowlist_profile_id",
                    "allowed_actions_json", "max_single_amount_yuan", "valid_from_iso", "valid_until_iso",
                    "revoked", "created_at_iso",
                ),
                ("authorization_id",),
                lambda r: {
                    **r,
                    "max_single_amount_yuan": _parse_decimal(r["max_single_amount_yuan"]),
                    "valid_from_iso": _parse_dt_utc(r["valid_from_iso"]),
                    "valid_until_iso": _parse_dt_utc(r["valid_until_iso"]),
                    "revoked": bool(r["revoked"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "vault_credentials",
                (
                    "credential_id", "display_name", "allowlist_profile_id", "authorization_id",
                    "login_url_pattern", "allowed_roles_json", "revoked", "created_at_iso", "updated_at_iso",
                ),
                ("credential_id",),
                lambda r: {
                    **r,
                    "revoked": bool(r.get("revoked", False)),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "vault_secret_fields",
                ("id", "credential_id", "field_name", "ciphertext", "nonce", "key_id", "updated_at_iso"),
                ("id",),
                lambda r: {
                    "id": int(r["id"]),
                    "credential_id": r["credential_id"],
                    "field_name": r["field_name"],
                    "ciphertext": bytes(r["ciphertext"]),
                    "nonce": bytes(r["nonce"]),
                    "key_id": r["key_id"],
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
            (
                "vault_access_audit",
                ("audit_id", "timestamp_iso", "task_id", "actor_role", "credential_id", "authorization_id", "target_url", "action", "outcome", "reason"),
                ("audit_id",),
                lambda r: {
                    **r,
                    "timestamp_iso": _parse_dt_utc(r["timestamp_iso"]),
                },
            ),
        ]

        vault_db = found_dbs.get("vault")
        for tbl, cols, conf, mapper in vault_specs:
            src_rows = [mapper(r) for r in _sqlite_table_rows(vault_db, tbl)] if vault_db else []
            if dry_run:
                stats.append(TableMigrationStat("vault", tbl, len(src_rows), 0, len(src_rows), vault_db is None))
            else:
                with engine.begin() as conn:
                    ins = _copy_table_rows(conn, schema="vault", table=tbl, columns=cols, conflict_cols=conf, rows=src_rows)
                    if tbl == "vault_secret_fields":
                        _sync_identity_sequence(conn, "vault.vault_secret_fields")
                    pg_after = _pg_count(conn, f"vault.{tbl}")
                stats.append(TableMigrationStat("vault", tbl, len(src_rows), pg_after, ins, vault_db is None))

        # 4. scripts (2 tables)
        scripts_db = found_dbs.get("scripts")
        scripts_specs: list[tuple[str, Sequence[str], Sequence[str], Any]] = [
            (
                "task_source_traces",
                (
                    "task_id", "tenant_id", "profile_id", "credential_id",
                    "origin_script_id", "origin_script_version", "has_replay_steps",
                    "status", "security_reason", "amount_columns_json", "quantity_columns_json",
                    "expected_fields_json", "attachments_meta_json", "trace_json", "created_at_iso",
                ),
                ("task_id",),
                lambda r: {
                    **r,
                    "has_replay_steps": bool(r["has_replay_steps"]),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                },
            ),
            (
                "script_versions",
                (
                    "id", "tenant_id", "script_id", "name", "profile_id", "version", "status", "parent_version",
                    "source_task_id", "last_seen_task_id", "occurrence_count",
                    "allow_business_vault_fields", "content_sha256", "file_sha256", "file_rel_path",
                    "created_by_user_id", "archived", "created_at_iso", "updated_at_iso",
                ),
                ("id",),
                lambda r: {
                    **r,
                    "id": int(r["id"]),
                    "version": int(r["version"]),
                    "occurrence_count": int(r["occurrence_count"]),
                    "allow_business_vault_fields": bool(r["allow_business_vault_fields"]),
                    "archived": bool(r.get("archived", 0)),
                    "created_by_user_id": (
                        str(r["created_by_user_id"]).strip()
                        if r.get("created_by_user_id") not in (None, "")
                        else task_owner_map.get(str(r.get("source_task_id") or ""))
                    ),
                    "created_at_iso": _parse_dt_utc(r["created_at_iso"]),
                    "updated_at_iso": _parse_dt_utc(r["updated_at_iso"]),
                },
            ),
        ]

        for tbl, cols, conf, mapper in scripts_specs:
            src_rows = [mapper(r) for r in _sqlite_table_rows(scripts_db, tbl)] if scripts_db else []
            if dry_run:
                stats.append(TableMigrationStat("scripts", tbl, len(src_rows), 0, len(src_rows), scripts_db is None))
            else:
                with engine.begin() as conn:
                    ins = _copy_table_rows(conn, schema="scripts", table=tbl, columns=cols, conflict_cols=conf, rows=src_rows)
                    if tbl == "script_versions":
                        _sync_identity_sequence(conn, "scripts.script_versions")
                    pg_after = _pg_count(conn, f"scripts.{tbl}")
                stats.append(TableMigrationStat("scripts", tbl, len(src_rows), pg_after, ins, scripts_db is None))
        if not dry_run:
            with engine.begin() as conn:
                for old_r, new_r in LEGACY_ROLE_MAP.items():
                    conn.execute(text("UPDATE backend.users SET role = :n WHERE role = :o"), {"n": new_r, "o": old_r})
                    conn.execute(text("UPDATE backend.backend_tasks SET initiator_role = :n WHERE initiator_role = :o"), {"n": new_r, "o": old_r})
                    conn.execute(text("UPDATE backend.backend_approvals SET initiator_role = :n WHERE initiator_role = :o"), {"n": new_r, "o": old_r})
                    conn.execute(text("UPDATE backend.backend_approvals SET first_approver_role = :n WHERE first_approver_role = :o"), {"n": new_r, "o": old_r})
                    conn.execute(text("UPDATE backend.batch_jobs SET created_by_role = :n WHERE created_by_role = :o"), {"n": new_r, "o": old_r})
                    conn.execute(text("UPDATE backend.backend_authorizations SET grantee_role = :n WHERE grantee_role = :o"), {"n": new_r, "o": old_r})
                conn.execute(
                    text(
                        """
                        UPDATE scripts.script_versions sv
                        SET created_by_user_id = bt.initiator_id
                        FROM backend.backend_tasks bt
                        WHERE sv.source_task_id = bt.task_id
                          AND (sv.created_by_user_id IS NULL OR BTRIM(sv.created_by_user_id) = '')
                        """
                    )
                )
    finally:
        engine.dispose()

    if dry_run:
        return MigrationReport(
            dry_run=True,
            masked_database_url=masked_dsn,
            table_stats=tuple(stats),
            audit_chain_valid=None,
            audit_chain_entries=0,
            vault_smoke_checked=0,
            scripts_verified=0,
            warnings=tuple(warnings),
        )

    # 5. Post-migration verification: audit chain + immutable script JSON + vault decrypt smoke
    chain_store = AuditChainStore(database_url=database_url)
    try:
        chain_report = chain_store.verify_chain()
    finally:
        chain_store.close()
    if not chain_report.valid:
        raise RuntimeError(
            f"Post-migration audit chain verification failed at seq={chain_report.first_broken_seq}: {chain_report.reason}"
        )

    eff_scripts_dir = (
        Path(scripts_base_dir)
        if scripts_base_dir is not None
        else (found_dbs["scripts"].parent if "scripts" in found_dbs else root_dir / "distilled_scripts")
    )
    scripts_verified = 0
    script_store = DistilledScriptStore(base_dir=eff_scripts_dir, database_url=database_url)
    try:
        if script_store.engine is not None:
            with script_store.engine.connect() as conn:
                ver_rows = conn.execute(
                    text("SELECT tenant_id, script_id, version FROM scripts.script_versions ORDER BY id ASC")
                ).fetchall()
            for tid, sid, ver in ver_rows:
                script_store.load_version_verified(str(tid), str(sid), int(ver))
                scripts_verified += 1
    finally:
        script_store.close()

    vault_smoke_checked = 0
    eff_master_key = vault_master_key or os.environ.get("VAULT_MASTER_KEY", "").strip()
    if eff_master_key:
        vault = CredentialVault(master_key=eff_master_key, database_url=database_url)
        try:
            for cred in vault.list_credentials():
                vault.get_forbidden_secrets(cred.credential_id)
                vault_smoke_checked += 1
        finally:
            vault.close()

    return MigrationReport(
        dry_run=False,
        masked_database_url=masked_dsn,
        table_stats=tuple(stats),
        audit_chain_valid=chain_report.valid,
        audit_chain_entries=chain_report.total_entries,
        vault_smoke_checked=vault_smoke_checked,
        scripts_verified=scripts_verified,
        warnings=tuple(warnings),
    )


def _format_report_table(report: MigrationReport) -> str:
    lines = [
        f"Target: {report.masked_database_url} (dry_run={report.dry_run})",
        "schema.table                         | sqlite | pg_after | inserted | note",
        "-------------------------------------+--------+----------+----------+----------------",
    ]
    for st in report.table_stats:
        fq = f"{st.schema}.{st.table}"
        note = "missing_db_skipped" if st.skipped_missing_db else "ok"
        lines.append(f"{fq:<36} | {st.sqlite_rows:>6} | {st.pg_rows_after:>8} | {st.inserted_or_planned:>8} | {note}")
    lines.append(
        f"audit_chain_valid={report.audit_chain_valid} (entries={report.audit_chain_entries}), "
        f"vault_smoke_checked={report.vault_smoke_checked}, scripts_verified={report.scripts_verified}"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Migrate SQLite four-DB state to PostgreSQL 16 four-schema database")
    parser.add_argument("--sqlite-dir", default="data", help="Root directory containing backend/audit/vault/distilled_scripts SQLite DBs")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""), help="PostgreSQL 16 DSN (postgresql+psycopg://...)")
    parser.add_argument("--dry-run", action="store_true", help="Inspect SQLite sources and print planned row counts without writing to PG")
    parser.add_argument("--vault-master-key", default=None, help="Optional Vault master key for post-migration decryption smoke test")
    parser.add_argument("--truncate-existing", action="store_true", help="Truncate target PG tables before importing")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.database_url:
        _LOGGER.error("Missing --database-url or DATABASE_URL environment variable")
        return 2

    report = migrate_sqlite_to_pg(
        sqlite_dir=args.sqlite_dir,
        database_url=args.database_url,
        dry_run=bool(args.dry_run),
        vault_master_key=args.vault_master_key,
        truncate_existing=bool(args.truncate_existing),
    )
    sys.stdout.write(_format_report_table(report) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
