# -*- coding: utf-8 -*-
"""W13 · PostgreSQL 16 实库 batch_jobs / batch_items 19 表建表、重启恢复与迁移测试。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def test_w13_pg_standalone_19_tables_and_batch_constraints(pg_test_url: str) -> None:
    auth = AuthStore(
        database_url=pg_test_url,
        jwt_secret="W13_PG_Jwt_Secret_Key_32_Bytes_Min!!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    state = BackendStateStore(database_url=pg_test_url)
    try:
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
                            WHERE table_schema = 'backend'
                            """
                        )
                    ).fetchall()
                }
            assert ("backend", "batch_jobs") in tables
            assert ("backend", "batch_items") in tables
            assert ("backend", "task_cost_ledgers") in tables
            assert ("backend", "tenant_model_configs") in tables
            assert ("backend", "user_model_configs") in tables

            insp = inspect(eng)
            cols_jobs = {c["name"] for c in insp.get_columns("batch_jobs", schema="backend")}
            assert {"batch_id", "script_version", "platform_cost_rmb", "max_cost_rmb", "source_encoding"}.issubset(cols_jobs)
        finally:
            eng.dispose()

        # 创建批次并验证 (batch_id, row_index) 唯一约束在 PG16 生效
        job = state.create_batch_job_with_items(
            batch_id="batch_pg_1",
            tenant_id="tenant_pg",
            created_by="op_1",
            created_by_role="OPERATOR",
            title="PG 批量测试",
            execution_mode="instruction",
            schedule_mode="immediate",
            initial_status="PENDING",
            profile_id="builtin_range",
            credential_id=None,
            script_id=None,
            script_version=None,
            tier="balanced",
            start_url="",
            source_filename="pg.csv",
            source_file_format="csv",
            source_encoding="utf-8-sig",
            source_sha256="abc123",
            column_mapping={},
            instruction_template="",
            instruction_column="req",
            amount_columns=(),
            quantity_columns=(),
            max_cost_rmb=Decimal("2.0000"),
            items_specs=[
                {
                    "item_id": "bitem_pg_1",
                    "row_index": 1,
                    "max_retries": 1,
                    "row_payload_json": json.dumps({"instruction": "r1"}),
                },
                {
                    "item_id": "bitem_pg_2",
                    "row_index": 2,
                    "max_retries": 0,
                    "row_payload_json": json.dumps({"instruction": "r2"}),
                },
            ],
        )
        assert job.total_rows == 2

        eng2 = create_engine(pg_test_url, future=True)
        try:
            with pytest.raises(IntegrityError):
                with eng2.begin() as conn:
                    now_dt = datetime.now(UTC)
                    conn.execute(
                        text(
                            """
                            INSERT INTO backend.batch_items (
                                item_id, batch_id, tenant_id, row_index, status, suspended_kind,
                                attempts, max_retries, error_retryable, row_payload_json, error_code,
                                error_message, receipt_summary_json, platform_cost_rmb, tenant_cost_status,
                                is_offpeak_routed, created_at_iso, updated_at_iso
                            ) VALUES (
                                'bitem_dup', 'batch_pg_1', 'tenant_pg', 1, 'PENDING', '',
                                0, 1, false, '{}', '', '', '{}', 0.0000, 'UNKNOWN', false, :ts, :ts
                            )
                            """
                        ),
                        {"ts": now_dt},
                    )
        finally:
            eng2.dispose()

        # PG16 启动恢复与 Decimal 成本汇总
        claimed_1 = state.claim_next_pending_batch_item("batch_pg_1")
        claimed_2 = state.claim_next_pending_batch_item("batch_pg_1")
        assert claimed_1 is not None and claimed_2 is not None
        reconciled = state.reconcile_interrupted_batch_items()
        assert set(reconciled) == {"bitem_pg_1", "bitem_pg_2"}

        it1 = state.get_batch_item_by_row("batch_pg_1", 1, tenant_id="tenant_pg")
        it2 = state.get_batch_item_by_row("batch_pg_1", 2, tenant_id="tenant_pg")
        assert it1.status == "PENDING"
        assert it2.status == "FAILED"
        assert it2.error_code == "SERVER_RESTART_RETRIES_EXHAUSTED"

        _, updated_job = state.update_batch_item_and_recompute(
            it1.item_id,
            status="COMPLETED",
            platform_cost_rmb=Decimal("0.1250"),
            tenant_cost_rmb=Decimal("0.0500"),
            tenant_cost_status="MEASURED",
        )
        assert updated_job.platform_cost_rmb == "0.1250"
        assert updated_job.completed_rows == 1
        assert updated_job.failed_rows == 1
    finally:
        state.close()
        auth.close()


def test_w13_pg_sqlite_migration_with_batch_tables(pg_test_url: str, tmp_path: Path) -> None:
    sqlite_dir = tmp_path / "sqlite_src"
    (sqlite_dir / "backend").mkdir(parents=True)
    state_sqlite = BackendStateStore(db_path=sqlite_dir / "backend" / "backend.db")
    try:
        state_sqlite.create_batch_job_with_items(
            batch_id="batch_mig_1",
            tenant_id="t_mig",
            created_by="op_mig",
            created_by_role="OPERATOR",
            title="迁移测试",
            execution_mode="script",
            schedule_mode="offpeak",
            initial_status="COMPLETED",
            profile_id="builtin_range",
            credential_id=None,
            script_id="sc_mig",
            script_version=3,
            tier="balanced",
            start_url="",
            source_filename="mig.csv",
            source_file_format="csv",
            source_encoding="gb18030",
            source_sha256="sha_mig",
            column_mapping={"a": "A"},
            instruction_template="",
            instruction_column="",
            amount_columns=(),
            quantity_columns=(),
            max_cost_rmb=Decimal("5.0000"),
            items_specs=[
                {
                    "item_id": "bitem_mig_1",
                    "row_index": 1,
                    "max_retries": 2,
                    "row_payload_json": json.dumps({"script_params": {"a": "1"}}),
                }
            ],
        )
    finally:
        state_sqlite.close()

    rep = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_dir,
        database_url=pg_test_url,
        truncate_existing=True,
    )
    job_stat = next(s for s in rep.table_stats if s.table == "batch_jobs")
    item_stat = next(s for s in rep.table_stats if s.table == "batch_items")
    assert job_stat.inserted_or_planned == 1
    assert item_stat.inserted_or_planned == 1

    # 幂等重跑
    rep2 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_dir,
        database_url=pg_test_url,
        truncate_existing=False,
    )
    job_stat2 = next(s for s in rep2.table_stats if s.table == "batch_jobs")
    assert job_stat2.inserted_or_planned == 0
    assert job_stat2.pg_rows_after == 1
