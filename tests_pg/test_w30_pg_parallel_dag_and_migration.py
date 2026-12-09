# -*- coding: utf-8 -*-
"""W30 · PostgreSQL 16 幂等补列（严格 24 表）、父子 DAG CRUD 与 SQLite->PG 迁移专项测试（0 skipped）。"""
from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
import json
from pathlib import Path
import sqlite3

import pytest
from sqlalchemy import create_engine, text

from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore, TenantAuditGateway, TenantIsolationViolationError
from core.audit_chain_store import AuditChainStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.script_store import DistilledScriptStore
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def test_01_pg_w30_idempotent_columns_strictly_24_tables_and_parent_child_crud(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    # 连续两次初始化验证四 Schema 与 W30 补列/索引幂等
    for _ in range(2):
        auth = AuthStore(jwt_secret=jwt_secret, database_url=pg_test_url)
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

            cols = {
                str(r[0])
                for r in conn.execute(
                    text(
                        """
                        SELECT column_name
                        FROM information_schema.columns
                        WHERE table_schema = 'backend' AND table_name = 'backend_tasks'
                        """
                    )
                ).fetchall()
            }
            assert {"orchestration_mode", "parent_task_id", "subtask_key", "depends_on_json"}.issubset(cols)
    finally:
        eng.dispose()

    auth = AuthStore(jwt_secret=jwt_secret, database_url=pg_test_url)
    state = BackendStateStore(engine=auth.engine)
    audit = AuditChainStore(database_url=pg_test_url)
    gw = TenantAuditGateway(audit, state)
    try:
        now = datetime.now(UTC)
        state.create_task(
            task_id="pg_single_1",
            tenant_id="tenant_a",
            initiator_id="u1",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="单任务",
            now=now,
        )
        state.create_task(
            task_id="pg_parent_1",
            tenant_id="tenant_a",
            initiator_id="u1",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="父编排任务",
            orchestration_mode="PARENT_DAG",
            now=now,
        )
        state.create_task(
            task_id="pg_child_a",
            tenant_id="tenant_a",
            initiator_id="u1",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="子任务A",
            orchestration_mode="CHILD_SUBTASK",
            parent_task_id="pg_parent_1",
            subtask_key="sub_a",
            depends_on=[],
            now=now,
        )
        state.create_task(
            task_id="pg_child_b",
            tenant_id="tenant_a",
            initiator_id="u1",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="子任务B",
            orchestration_mode="CHILD_SUBTASK",
            parent_task_id="pg_parent_1",
            subtask_key="sub_b",
            depends_on=["sub_a"],
            now=now,
        )

        # list_tasks 默认 include_children=True；include_children=False 仅返回顶层
        all_rows = state.list_tasks("tenant_a")
        assert len(all_rows) == 4
        top_rows = state.list_tasks("tenant_a", include_children=False)
        assert {r.task_id for r in top_rows} == {"pg_single_1", "pg_parent_1"}

        # list_subtasks_for_parent 正常返回与跨租户拒绝
        subs = state.list_subtasks_for_parent("pg_parent_1", tenant_id="tenant_a")
        assert [(s.task_id, s.subtask_key, json.loads(s.depends_on_json)) for s in subs] == [
            ("pg_child_a", "sub_a", []),
            ("pg_child_b", "sub_b", ["sub_a"]),
        ]
        with pytest.raises(TenantIsolationViolationError):
            state.list_subtasks_for_parent("pg_parent_1", tenant_id="tenant_b")

        # 结构化 receipt_summary 写入与 reconcile_task_projection_from_chain 不误覆盖 PARENT_DAG 终态
        gw.append_tenant_event(
            tenant_id="tenant_a",
            task_id="pg_parent_1",
            event_kind=AuditEventKind.TASK_STARTED,
            payload={"profile_id": "builtin_range"},
        )
        state.update_task(
            "pg_parent_1",
            status="FAILED",
            receipt_summary={
                "completed_subtasks": [{"subtask_key": "sub_a", "status": "COMPLETED"}],
                "failed_subtasks": [{"subtask_key": "sub_b", "status": "FAILED"}],
            },
        )
        rec_st = gw.reconcile_task_projection_from_chain(task_id="pg_parent_1", tenant_id="tenant_a")
        assert rec_st == "FAILED"
        p_after = state.get_task("pg_parent_1")
        assert p_after is not None
        assert p_after.status == "FAILED"
        assert p_after.orchestration_mode == "PARENT_DAG"
        parsed_rcpt = json.loads(p_after.receipt_summary_json)
        assert len(parsed_rcpt["completed_subtasks"]) == 1
        assert len(parsed_rcpt["failed_subtasks"]) == 1
    finally:
        audit.close()
        state.close()
        auth.close()


def test_02_pg_migrate_sqlite_to_pg_with_dag_and_legacy_missing_columns(
    pg_test_url: str,
    tmp_path: Path,
) -> None:
    # A. 新版含 W30 四列的 SQLite 迁移到 PG
    src_new = tmp_path / "src_new"
    (src_new / "backend").mkdir(parents=True)
    auth_s = AuthStore(jwt_secret=AuthStore.generate_jwt_secret(), db_path=src_new / "backend" / "backend.db")
    state_s = BackendStateStore(engine=auth_s.engine)
    now = datetime.now(UTC)
    state_s.create_task(
        task_id="mig_parent",
        tenant_id="tenant_a",
        initiator_id="u1",
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="迁移父任务",
        orchestration_mode="PARENT_DAG",
        now=now,
    )
    state_s.update_task(
        "mig_parent",
        status="COMPLETED",
        receipt_summary={"completed_subtasks": [{"subtask_key": "s1", "status": "COMPLETED"}], "failed_subtasks": []},
    )
    state_s.create_task(
        task_id="mig_child",
        tenant_id="tenant_a",
        initiator_id="u1",
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="迁移子任务",
        orchestration_mode="CHILD_SUBTASK",
        parent_task_id="mig_parent",
        subtask_key="s1",
        depends_on=["s0"],
        now=now,
    )
    state_s.close()
    auth_s.close()

    rep_new = migrate_sqlite_to_pg(sqlite_dir=src_new, database_url=pg_test_url, truncate_existing=True)
    assert rep_new.dry_run is False

    pg_state = BackendStateStore(database_url=pg_test_url)
    try:
        p = pg_state.get_task("mig_parent")
        c = pg_state.get_task("mig_child")
        assert p is not None and p.orchestration_mode == "PARENT_DAG" and p.status == "COMPLETED"
        assert c is not None
        assert c.orchestration_mode == "CHILD_SUBTASK"
        assert c.parent_task_id == "mig_parent"
        assert c.subtask_key == "s1"
        assert json.loads(c.depends_on_json) == ["s0"]
    finally:
        pg_state.close()

    # B. 模拟旧版 SQLite（backend_tasks 缺少 W30 四列）向 PG 迁移回填默认值
    src_legacy = tmp_path / "src_legacy"
    (src_legacy / "backend").mkdir(parents=True)
    legacy_db = src_legacy / "backend" / "backend.db"
    conn = sqlite3.connect(str(legacy_db))
    try:
        conn.execute(
            """
            CREATE TABLE backend_tasks (
                task_id VARCHAR(64) PRIMARY KEY,
                tenant_id VARCHAR(64) NOT NULL,
                initiator_id VARCHAR(64) NOT NULL,
                initiator_role VARCHAR(32) NOT NULL,
                profile_id VARCHAR(64) NOT NULL,
                credential_id VARCHAR(64),
                tier VARCHAR(32) NOT NULL,
                instruction TEXT NOT NULL,
                status VARCHAR(48) NOT NULL,
                circuit_break_reason VARCHAR(32) NOT NULL,
                steps_used INTEGER NOT NULL,
                vision_calls_used INTEGER NOT NULL,
                total_cost_rmb VARCHAR(32) NOT NULL,
                amount_columns_json TEXT NOT NULL,
                quantity_columns_json TEXT NOT NULL,
                attachment_paths_json TEXT NOT NULL,
                expected_fields_json TEXT NOT NULL,
                clarification_questions_json TEXT NOT NULL,
                receipt_summary_json TEXT NOT NULL,
                pending_approval_id VARCHAR(64),
                active_session_id VARCHAR(64),
                suspended_since_iso VARCHAR(64),
                error_message TEXT NOT NULL,
                security_reason TEXT NOT NULL,
                created_at_iso VARCHAR(64) NOT NULL,
                updated_at_iso VARCHAR(64) NOT NULL
            )
            """
        )
        now_iso = datetime.now(UTC).isoformat()
        conn.execute(
            """
            INSERT INTO backend_tasks VALUES (
                'legacy_task_1', 'tenant_a', 'u1', 'OPERATOR', 'builtin_range', NULL,
                'balanced', '旧库单任务', 'COMPLETED', 'NONE', 2, 0, '0.0010',
                '[]', '[]', '[]', '[]', '[]', '{}', NULL, NULL, NULL, '', '', ?, ?
            )
            """,
            (now_iso, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    migrate_sqlite_to_pg(sqlite_dir=src_legacy, database_url=pg_test_url, truncate_existing=True)

    pg_state2 = BackendStateStore(database_url=pg_test_url)
    try:
        leg = pg_state2.get_task("legacy_task_1")
        assert leg is not None
        assert leg.orchestration_mode == "SINGLE"
        assert leg.parent_task_id is None
        assert leg.subtask_key is None
        assert leg.depends_on_json == "[]"
        assert leg.initiator_role == "USER"
    finally:
        pg_state2.close()

    # 验证迁移后 PG 严格保持 24 表
    eng = create_engine(pg_test_url, future=True)
    try:
        with eng.connect() as pg_conn:
            cnt = int(
                pg_conn.execute(
                    text(
                        """
                        SELECT COUNT(*)
                        FROM information_schema.tables
                        WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts')
                        """
                    )
                ).scalar_one()
            )
            assert cnt == 24
    finally:
        eng.dispose()
