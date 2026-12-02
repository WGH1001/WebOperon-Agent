# -*- coding: utf-8 -*-
"""W23 · PostgreSQL 16 通知/品牌/字典持久化、24 表架构与迁移脚本幂等性实库测试。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
import secrets

from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore
from core.audit_chain_store import AuditChainStore
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.script_store import DistilledScriptStore
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _ephemeral_pw() -> str:
    return f"W23Pg!{secrets.token_urlsafe(8)}aA1@"


def test_w23_pg_24_tables_columns_crud_decimal_sort_and_migration(pg_test_url: str, tmp_path: Path) -> None:
    jwt_sec = AuthStore.generate_jwt_secret()
    mkey = CredentialVault.generate_master_key()
    auth_pg = AuthStore(database_url=pg_test_url, jwt_secret=jwt_sec)
    state_pg = BackendStateStore(database_url=pg_test_url)
    vault_pg = CredentialVault(master_key=mkey, database_url=pg_test_url)
    audit_pg = AuditChainStore(database_url=pg_test_url)
    scripts_pg = DistilledScriptStore(base_dir=tmp_path / "pg_scripts", database_url=pg_test_url)
    # 二次初始化幂等性
    auth_pg2 = AuthStore(database_url=pg_test_url, jwt_secret=jwt_sec)
    state_pg2 = BackendStateStore(database_url=pg_test_url)
    assert auth_pg2 is not None and state_pg2 is not None
    vault_pg.close()
    audit_pg.close()
    scripts_pg.close()

    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as conn:
            tables = {
                f"{r[0]}.{r[1]}"
                for r in conn.execute(
                    text(
                        "SELECT table_schema, table_name "
                        "FROM information_schema.tables "
                        "WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts') "
                        "AND table_type = 'BASE TABLE'"
                    )
                ).fetchall()
            }
            assert len(tables) == 24
            assert "backend.user_notifications" in tables
            assert "backend.tenant_dictionaries" in tables

            cols = {
                (r[0], r[1], r[2])
                for r in conn.execute(
                    text(
                        "SELECT table_schema, table_name, column_name "
                        "FROM information_schema.columns "
                        "WHERE table_schema = 'backend' "
                        "AND table_name IN ('tenants', 'users', 'backend_tasks')"
                    )
                ).fetchall()
            }
            for col in ("brand_title", "brand_subtitle", "brand_logo_data_url", "brand_theme"):
                assert ("backend", "tenants", col) in cols
            assert ("backend", "users", "department_code") in cols
            assert ("backend", "users", "position_code") in cols
            assert ("backend", "backend_tasks", "category_code") in cols

        # PG16 品牌、用户组织、通知、数据字典 CRUD 与唯一约束
        auth_pg.ensure_tenant("t_pg_w23", name="PG租户")
        auth_pg.update_tenant_branding(
            "t_pg_w23",
            brand_title="PG定制平台",
            brand_subtitle="副标题",
            brand_theme="dark",
        )
        auth_pg.update_tenant_logo("t_pg_w23", logo_data_url="data:image/png;base64,iVBORw0KGgo=")
        br = auth_pg.get_tenant_branding("t_pg_w23")
        assert br["brand_title"] == "PG定制平台"
        assert br["brand_theme"] == "dark"

        d1 = state_pg.create_dictionary(
            tenant_id="t_pg_w23",
            dict_type="department",
            code="rd",
            label="研发部",
            sort_order=1,
            created_by="adm_pg",
        )
        assert d1.label == "研发部"

        with eng.begin() as conn:
            try:
                conn.execute(
                    text(
                        "INSERT INTO backend.tenant_dictionaries "
                        "(dict_id, tenant_id, dict_type, code, label, sort_order, enabled, created_by, created_at_iso, updated_at_iso) "
                        "VALUES ('dict_dup', 't_pg_w23', 'department', 'rd', '重复', 2, TRUE, 'adm', '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')"
                    )
                )
                raise AssertionError("应触发 uq_tenant_dict_code 联合唯一约束")
            except IntegrityError:
                pass

        state_pg.create_notifications_bulk(
            tenant_id="t_pg_w23",
            user_ids=["u_pg_1", "u_pg_2"],
            category="approval",
            title="提交前人工确认待处理",
            content="PG 通知内容",
            related_type="approval",
            related_id="apr_pg_1",
        )
        n_res = state_pg.list_notifications(tenant_id="t_pg_w23", user_id="u_pg_1")
        assert n_res["unread_count"] == 1
        state_pg.mark_notification_read(
            tenant_id="t_pg_w23",
            user_id="u_pg_1",
            notification_id=n_res["items"][0]["notification_id"],
        )
        assert state_pg.list_notifications(tenant_id="t_pg_w23", user_id="u_pg_1")["unread_count"] == 0

        # PG16 Decimal cost sort ('9.0000' < '10.0000')
        base_t = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
        state_pg.create_task(
            task_id="pg_cost_9",
            tenant_id="t_pg_w23",
            initiator_id="u_pg_1",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="fast",
            instruction="t9",
            category_code="rd_cat",
            now=base_t,
        )
        state_pg.update_task("pg_cost_9", status="COMPLETED", total_cost_rmb=Decimal("9.0000"))
        state_pg.create_task(
            task_id="pg_cost_10",
            tenant_id="t_pg_w23",
            initiator_id="u_pg_1",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="fast",
            instruction="t10",
            category_code="rd_cat",
            now=base_t + timedelta(minutes=1),
        )
        state_pg.update_task("pg_cost_10", status="COMPLETED", total_cost_rmb=Decimal("10.0000"))
        sorted_pg = state_pg.list_tasks("t_pg_w23", sort_by="total_cost_rmb", sort_order="asc")
        assert [t.total_cost_rmb for t in sorted_pg] == ["9.0000", "10.0000"]

        # SQLite -> PG16 迁移两次（幂等）验证 24 表新列与新表全量迁入
        sqlite_root = tmp_path / "sqlite_w23"
        sq_auth = AuthStore(db_path=sqlite_root / "backend" / "backend.db", jwt_secret=jwt_sec)
        sq_state = BackendStateStore(engine=sq_auth.engine)
        sq_audit = AuditChainStore(db_path=sqlite_root / "audit" / "audit.db")
        sq_vault = CredentialVault(sqlite_root / "vault" / "vault.db", master_key=mkey)
        sq_scripts = DistilledScriptStore(base_dir=sqlite_root / "distilled_scripts")

        sq_auth.ensure_tenant("t_sq_23", name="SQLite租户")
        sq_auth.update_tenant_branding("t_sq_23", brand_title="迁移品牌", brand_theme="slate")
        u_sq = sq_auth.create_user(
            tenant_id="t_sq_23",
            username="u_mig",
            password=_ephemeral_pw(),
            role="USER",
            department_code="dept_mig",
            position_code="pos_mig",
        )
        sq_state.create_dictionary(
            tenant_id="t_sq_23",
            dict_type="department",
            code="dept_mig",
            label="迁移部",
            created_by=u_sq.user_id,
        )
        sq_state.create_notification(
            tenant_id="t_sq_23",
            user_id=u_sq.user_id,
            category="system",
            title="迁移通知",
            content="迁移内容",
        )
        sq_state.create_task(
            task_id="task_sq_23",
            tenant_id="t_sq_23",
            initiator_id=u_sq.user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="mig task",
            category_code="cat_mig",
        )
        sq_state.close()
        sq_auth.close()
        sq_audit.close()
        sq_vault.close()
        sq_scripts.close()

        rep1 = migrate_sqlite_to_pg(
            sqlite_dir=sqlite_root,
            database_url=pg_test_url,
            dry_run=False,
            vault_master_key=mkey,
        )
        rep2 = migrate_sqlite_to_pg(
            sqlite_dir=sqlite_root,
            database_url=pg_test_url,
            dry_run=False,
            vault_master_key=mkey,
        )
        assert rep1 is not None
        assert all(st.inserted_or_planned == 0 for st in rep2.table_stats)

        assert auth_pg.get_tenant_branding("t_sq_23")["brand_title"] == "迁移品牌"
        assert auth_pg.get_user(u_sq.user_id).department_code == "dept_mig"  # type: ignore[union-attr]
        assert state_pg.get_task("task_sq_23").category_code == "cat_mig"  # type: ignore[union-attr]
        assert state_pg.list_dictionaries("t_sq_23")[0].label == "迁移部"
        assert state_pg.list_notifications(tenant_id="t_sq_23", user_id=u_sq.user_id)["unread_count"] == 1
    finally:
        eng.dispose()
