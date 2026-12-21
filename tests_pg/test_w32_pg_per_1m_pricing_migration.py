# -*- coding: utf-8 -*-
"""W32 · PostgreSQL 16 幂等补列（严格 24 表）、百万单价 CRUD 与历史 per_1k SQLite 迁移回填专项测试（0 skipped）。"""
from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
import secrets
import sqlite3

from sqlalchemy import create_engine, text

from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore
from core.audit_chain_store import AuditChainStore
from core.credential_vault import CredentialVault
from core.script_store import DistilledScriptStore
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _rand_key() -> str:
    return f"sk-{secrets.token_urlsafe(18)}"


def test_01_pg_w32_idempotent_columns_strictly_24_tables_and_per_1m_crud(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    # 连续两次初始化验证四 Schema 建表与 W32 补列幂等
    for _ in range(2):
        auth = AuthStore(jwt_secret=jwt_secret, database_url=pg_test_url, vault_master_key=master_key)
        state = BackendStateStore(engine=auth.engine)
        vault = CredentialVault(master_key=master_key, database_url=pg_test_url)
        audit = AuditChainStore(database_url=pg_test_url)
        scripts = DistilledScriptStore(base_dir=tmp_path / "scripts", database_url=pg_test_url)
        scripts.close()
        audit.close()
        vault.close()
        state.close()
        auth.close()

    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as conn:
            tables = {
                (r[0], r[1])
                for r in conn.execute(
                    text(
                        """
                        SELECT table_schema, table_name
                        FROM information_schema.tables
                        WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts')
                        """
                    )
                ).fetchall()
            }
            assert len(tables) == 24, f"PG 表总数必须严格保持 24 张，实际 {len(tables)}: {sorted(tables)}"
            for tbl in ("tenant_model_configs", "user_model_configs"):
                cols = {
                    str(r[0])
                    for r in conn.execute(
                        text(
                            """
                            SELECT column_name
                            FROM information_schema.columns
                            WHERE table_schema = 'backend' AND table_name = :tbl
                            """
                        ),
                        {"tbl": tbl},
                    ).fetchall()
                }
                assert {"tenant_price_in_per_1m", "tenant_price_out_per_1m"}.issubset(cols)
                assert {"tenant_price_in_per_1k", "tenant_price_out_per_1k"}.issubset(cols)
    finally:
        eng.dispose()

    auth = AuthStore(jwt_secret=jwt_secret, database_url=pg_test_url, vault_master_key=master_key)
    try:
        now = datetime(2026, 12, 18, 8, 0, 0, tzinfo=UTC)
        auth.ensure_tenant("t_pg_w32", name="W32 PG 租户", now=now)
        u = auth.create_user(
            tenant_id="t_pg_w32",
            username="pg_w32_u",
            password=f"Pw-{secrets.token_urlsafe(12)}",
            role="USER",
            now=now,
        )

        # 主口径 per_1m：精存 0.0280/0.1000，并同步派生 /1000 到兼容列
        t_row = auth.upsert_tenant_model_config(
            tenant_id="t_pg_w32",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://llm.example.com/v1",
            text_model="low-cost-llm",
            api_key=_rand_key(),
            api_key_action="set",
            tenant_price_in_per_1m="0.0280",
            tenant_price_out_per_1m="0.1000",
            updated_by="adm",
            now=now,
        )
        assert t_row.tenant_price_in_per_1m == "0.0280"
        assert t_row.tenant_price_out_per_1m == "0.1000"
        assert t_row.tenant_price_in_per_1k == "0.0000"
        assert t_row.tenant_price_out_per_1k == "0.0001"

        # 旧调用仅传 per_1k：自动 ×1000 同步写入 per_1m
        t_row2 = auth.upsert_tenant_model_config(
            tenant_id="t_pg_w32",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://llm.example.com/v1",
            text_model="low-cost-llm",
            api_key_action="keep",
            tenant_price_in_per_1k="0.0035",
            tenant_price_out_per_1k="0.0105",
            updated_by="adm",
            now=now,
        )
        assert t_row2.tenant_price_in_per_1m == "3.5000"
        assert t_row2.tenant_price_out_per_1m == "10.5000"
        assert t_row2.tenant_price_in_per_1k == "0.0035"
        assert t_row2.tenant_price_out_per_1k == "0.0105"

        # 个人表 per_1m 精存 + preserve_prices=True 不改单价
        u_row = auth.upsert_user_model_config(
            tenant_id="t_pg_w32",
            user_id=u.user_id,
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://usr.example.com/v1",
            text_model="usr-low-cost-llm",
            api_key=_rand_key(),
            api_key_action="set",
            tenant_price_in_per_1m="0.0280",
            tenant_price_out_per_1m="0.1000",
            updated_by="adm",
            now=now,
        )
        assert u_row.tenant_price_in_per_1m == "0.0280"
        assert u_row.tenant_price_out_per_1m == "0.1000"
        assert u_row.tenant_price_in_per_1k == "0.0000"
        assert u_row.tenant_price_out_per_1k == "0.0001"
        u_row2 = auth.upsert_user_model_config(
            tenant_id="t_pg_w32",
            user_id=u.user_id,
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://usr.example.com/v1",
            text_model="usr-low-cost-llm-2",
            api_key_action="keep",
            preserve_prices=True,
            updated_by=u.user_id,
            now=now,
        )
        assert u_row2.tenant_price_in_per_1m == "0.0280"
        assert u_row2.tenant_price_out_per_1m == "0.1000"
        assert u_row2.tenant_price_in_per_1k == "0.0000"
        assert u_row2.tenant_price_out_per_1k == "0.0001"

        # 模拟历史仅存 per_1k 的 PG 记录：清空 per_1m 后重启 AuthStore 自动回填
        with auth.engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE backend.tenant_model_configs SET tenant_price_in_per_1m = NULL, "
                    "tenant_price_out_per_1m = NULL, tenant_price_in_per_1k = '0.0025', "
                    "tenant_price_out_per_1k = '0.0075' WHERE tenant_id = 't_pg_w32'"
                )
            )
            conn.execute(
                text(
                    "UPDATE backend.user_model_configs SET tenant_price_in_per_1m = NULL, "
                    "tenant_price_out_per_1m = NULL, tenant_price_in_per_1k = '0.0040', "
                    "tenant_price_out_per_1k = '0.0120' WHERE tenant_id = 't_pg_w32' AND user_id = :uid"
                ),
                {"uid": u.user_id},
            )
    finally:
        auth.close()

    auth2 = AuthStore(jwt_secret=jwt_secret, database_url=pg_test_url, vault_master_key=master_key)
    try:
        t_back = auth2.get_tenant_model_config("t_pg_w32")
        assert t_back is not None
        assert t_back.tenant_price_in_per_1m == "2.5000"
        assert t_back.tenant_price_out_per_1m == "7.5000"
        assert t_back.tenant_price_in_per_1k == "0.0025"
        assert t_back.tenant_price_out_per_1k == "0.0075"
        u_back = auth2.get_user_model_config("t_pg_w32", u.user_id)
        assert u_back is not None
        assert u_back.tenant_price_in_per_1m == "4.0000"
        assert u_back.tenant_price_out_per_1m == "12.0000"
    finally:
        auth2.close()

    eng2 = create_engine(pg_test_url, future=True)
    try:
        with eng2.connect() as conn:
            cnt = int(
                conn.execute(
                    text(
                        """
                        SELECT COUNT(*) FROM information_schema.tables
                        WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts')
                        """
                    )
                ).scalar_one()
            )
            assert cnt == 24
    finally:
        eng2.dispose()


def test_02_migrate_sqlite_legacy_per_1k_only_rows_backfill_per_1m(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    sqlite_root = tmp_path / "sqlite_src"
    (sqlite_root / "backend").mkdir(parents=True, exist_ok=True)
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    src = AuthStore(
        db_path=sqlite_root / "backend" / "backend.db",
        jwt_secret=jwt_secret,
        vault_master_key=master_key,
    )
    try:
        now = datetime(2026, 12, 18, 8, 0, 0, tzinfo=UTC)
        src.ensure_tenant("t_mig_w32", name="W32迁移租户", now=now)
        u = src.create_user(
            tenant_id="t_mig_w32",
            username="mig_w32_u",
            password=f"Pw-{secrets.token_urlsafe(12)}",
            role="USER",
            now=now,
        )
        src.upsert_tenant_model_config(
            tenant_id="t_mig_w32",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://llm.example.com/v1",
            text_model="legacy-llm",
            tenant_price_in_per_1k="0.0025",
            tenant_price_out_per_1k="0.0075",
            updated_by="adm",
            now=now,
        )
        src.upsert_user_model_config(
            tenant_id="t_mig_w32",
            user_id=u.user_id,
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://usr.example.com/v1",
            text_model="legacy-usr-llm",
            tenant_price_in_per_1k=Decimal("0.0040"),
            tenant_price_out_per_1k=Decimal("0.0120"),
            updated_by="adm",
            now=now,
        )
        mig_uid = u.user_id
    finally:
        src.close()

    # 模拟 W31 及之前的老库：删除 *_per_1m 两列，仅保留历史 *_per_1k 列值
    db_file = sqlite_root / "backend" / "backend.db"
    with sqlite3.connect(str(db_file)) as conn:
        for tbl in ("tenant_model_configs", "user_model_configs"):
            conn.execute(f"ALTER TABLE {tbl} DROP COLUMN tenant_price_in_per_1m")
            conn.execute(f"ALTER TABLE {tbl} DROP COLUMN tenant_price_out_per_1m")
        conn.commit()
        for tbl in ("tenant_model_configs", "user_model_configs"):
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
            assert "tenant_price_in_per_1m" not in cols
            assert "tenant_price_in_per_1k" in cols

    rep = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        truncate_existing=True,
    )
    stat_t = next(s for s in rep.table_stats if s.table == "tenant_model_configs")
    stat_u = next(s for s in rep.table_stats if s.table == "user_model_configs")
    assert stat_t.inserted_or_planned == 1 and stat_t.pg_rows_after == 1
    assert stat_u.inserted_or_planned == 1 and stat_u.pg_rows_after == 1

    # 幂等重跑
    rep2 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        truncate_existing=False,
    )
    assert next(s for s in rep2.table_stats if s.table == "tenant_model_configs").inserted_or_planned == 0
    assert next(s for s in rep2.table_stats if s.table == "user_model_configs").inserted_or_planned == 0

    pg_auth = AuthStore(
        jwt_secret=jwt_secret,
        database_url=pg_test_url,
        vault_master_key=master_key,
    )
    try:
        t_row = pg_auth.get_tenant_model_config("t_mig_w32")
        assert t_row is not None
        assert t_row.tenant_price_in_per_1m == "2.5000"
        assert t_row.tenant_price_out_per_1m == "7.5000"
        assert t_row.tenant_price_in_per_1k == "0.0025"
        assert t_row.tenant_price_out_per_1k == "0.0075"
        u_row = pg_auth.get_user_model_config("t_mig_w32", mig_uid)
        assert u_row is not None
        assert u_row.tenant_price_in_per_1m == "4.0000"
        assert u_row.tenant_price_out_per_1m == "12.0000"
        assert u_row.tenant_price_in_per_1k == "0.0040"
        assert u_row.tenant_price_out_per_1k == "0.0120"
    finally:
        pg_auth.close()
