# -*- coding: utf-8 -*-
"""W11 · PostgreSQL 16 生产持久化、并发防篡改与四库迁移专项测试（>= 12 项，0 skipped）。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore, TenantIsolationViolationError
from core.audit_chain_store import AuditChainStore
from core.audit_models import AuditEventKind
from core.credential_vault import AuthorizationSpec, CredentialVault, VaultIntegrityError
from core.db_engine import create_db_engine, is_postgres_engine
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    RequiredParamSpec,
    ScriptDiffSummary,
    SemanticLocator,
    StepAssertion,
    TaskSourceTraceRecord,
    compute_script_content_sha256,
)
from core.script_store import DistilledScriptStore
from core.settings import AppSettings
from scripts.migrate_sqlite_to_pg import migrate_sqlite_to_pg


def _sample_script(
    *,
    tenant_id: str = "t1",
    script_id: str = "s1",
    version: int = 1,
    status: str = "DRAFT",
    parent_version: int | None = None,
    action_value_template: str = "{{param.remark}}",
) -> DistilledScriptVersion:
    step = DistilledStep(
        step_index=1,
        action="fill",
        locator=SemanticLocator(
            role="textbox",
            accessible_name="备注",
            testid="remark",
            expected_phase="BUSINESS",
            url_path_prefix="/portal",
        ),
        action_value_template=action_value_template,
        recorded_action_level="L2",
        assertion=StepAssertion(expected_url_path_prefix="/portal"),
    )
    content_sha = compute_script_content_sha256(
        profile_id="builtin_range",
        required_params=(RequiredParamSpec(field_key="remark", label="备注"),),
        amount_columns=("金额",),
        quantity_columns=("数量",),
        allow_business_vault_fields=False,
        expected_field_templates=(),
        steps=(step,),
    )
    now_iso = datetime.now(UTC).isoformat()
    return DistilledScriptVersion(
        script_id=script_id,
        tenant_id=tenant_id,
        name="申报剧本",
        profile_id="builtin_range",
        version=version,
        status=status,  # type: ignore[arg-type]
        parent_version=parent_version,
        source_task_id="task-src-1",
        last_seen_task_id="task-src-1",
        occurrence_count=1,
        required_params=(RequiredParamSpec(field_key="remark", label="备注"),),
        amount_columns=("金额",),
        quantity_columns=("数量",),
        allow_business_vault_fields=False,
        steps=(step,),
        expected_field_templates=(),
        diff_summary=ScriptDiffSummary(parent_version=parent_version),
        content_sha256=content_sha,
        created_at_iso=now_iso,
        updated_at_iso=now_iso,
    )


def test_01_pg_four_schemas_create_all_idempotent_and_column_types(pg_test_url: str, tmp_path: Path) -> None:
    jwt_secret = AuthStore.generate_jwt_secret()
    master_key = CredentialVault.generate_master_key()

    # Run initialization twice to verify idempotency (CREATE SCHEMA IF NOT EXISTS + create_all)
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
            schemas = {
                r[0]
                for r in conn.execute(
                    text("SELECT schema_name FROM information_schema.schemata")
                ).fetchall()
            }
            assert {"backend", "audit", "vault", "scripts"}.issubset(schemas)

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
            expected_w11_tables = {
                ("backend", "tenants"),
                ("backend", "users"),
                ("backend", "stream_tickets"),
                ("backend", "backend_tasks"),
                ("backend", "backend_approvals"),
                ("backend", "tenant_vault_bindings"),
                ("backend", "frame_task_bindings"),
                ("backend", "backend_authorizations"),
                ("audit", "audit_chain_entries"),
                ("vault", "authorization_records"),
                ("vault", "vault_credentials"),
                ("vault", "vault_secret_fields"),
                ("vault", "vault_access_audit"),
                ("scripts", "task_source_traces"),
                ("scripts", "script_versions"),
            }
            expected_w12_5_tables = {
                ("backend", "tenant_model_configs"),
                ("backend", "task_cost_ledgers"),
            }
            expected_w13_tables = {
                ("backend", "batch_jobs"),
                ("backend", "batch_items"),
            }
            expected_w13_5_tables = {
                ("backend", "user_model_configs"),
            }
            expected_w22_tables = {
                ("backend", "http_traffic_logs"),
            }
            expected_w23_tables = {
                ("backend", "user_notifications"),
                ("backend", "tenant_dictionaries"),
            }
            assert len(expected_w11_tables) == 15
            assert expected_w11_tables.issubset(tables)
            assert expected_w12_5_tables.issubset(tables)
            assert expected_w13_tables.issubset(tables)
            assert expected_w13_5_tables.issubset(tables)
            assert expected_w22_tables.issubset(tables)
            assert expected_w23_tables.issubset(tables)
            assert len(tables) == 24

            col_types = {
                (r[0], r[1], r[2]): r[3]
                for r in conn.execute(
                    text(
                        """
                        SELECT table_schema, table_name, column_name, data_type
                        FROM information_schema.columns
                        WHERE table_schema IN ('backend', 'audit', 'vault', 'scripts')
                        """
                    )
                ).fetchall()
            }
            assert col_types[("backend", "backend_tasks", "total_cost_rmb")] == "numeric"
            assert col_types[("backend", "tenants", "dual_review_amount_threshold_yuan")] == "numeric"
            assert col_types[("backend", "tenants", "allow_user_byok")] == "boolean"
            assert col_types[("vault", "authorization_records", "max_single_amount_yuan")] == "numeric"
            assert col_types[("backend", "backend_tasks", "created_at_iso")] == "timestamp with time zone"
            assert col_types[("vault", "vault_secret_fields", "ciphertext")] == "bytea"
            assert col_types[("vault", "vault_secret_fields", "nonce")] == "bytea"
            assert col_types[("audit", "audit_chain_entries", "created_at")] == "character varying"
            assert col_types[("audit", "audit_chain_entries", "created_at_ts")] == "timestamp with time zone"
            assert col_types[("audit", "audit_chain_entries", "payload_json")] == "text"
            assert col_types[("scripts", "task_source_traces", "has_replay_steps")] == "boolean"
    finally:
        eng.dispose()


def test_02_pg_auth_store_tenant_user_crud_and_isolation(pg_test_url: str) -> None:
    auth = AuthStore(jwt_secret=AuthStore.generate_jwt_secret(), database_url=pg_test_url)
    try:
        t1 = auth.ensure_tenant("tenant_a", name="租户A", dual_review_enabled=True, dual_review_amount_threshold_yuan=Decimal("5000.50"))
        assert t1.dual_review_amount_threshold_yuan == "5000.50"
        u1 = auth.create_user(tenant_id="tenant_a", username="alice", password="Password123!", role="OPERATOR")
        auth.create_user(tenant_id="tenant_b", username="alice", password="Password123!", role="APPROVER")

        with pytest.raises(ValueError):
            auth.create_user(tenant_id="tenant_a", username="alice", password="OtherPassword1!", role="OPERATOR")

        authed = auth.authenticate_user("tenant_a", "alice", "Password123!")
        tok, _ = auth.issue_access_token(authed)
        verified = auth.verify_access_token(tok)
        assert verified.tenant_id == "tenant_a"
        assert verified.user_id == u1.user_id

        ticket, _, _ = auth.issue_stream_ticket(verified, task_id="task-1", channel="sse")
        t_user = auth.verify_stream_ticket(ticket, task_id="task-1", channel="sse")
        assert t_user.tenant_id == "tenant_a"
    finally:
        auth.close()


def test_03_pg_state_store_decimal_and_timestamptz_roundtrip(pg_test_url: str) -> None:
    auth = AuthStore(jwt_secret=AuthStore.generate_jwt_secret(), database_url=pg_test_url)
    state = BackendStateStore(engine=auth.engine)
    try:
        now_dt = datetime(2026, 11, 27, 5, 30, 15, tzinfo=UTC)
        state.create_task(
            task_id="task-pg-1",
            tenant_id="tenant_a",
            initiator_id="u1",
            initiator_role="OPERATOR",
            profile_id="builtin_range",
            credential_id="cred-1",
            tier="balanced",
            instruction="测试PG往返",
            now=now_dt,
        )
        updated = state.update_task(
            "task-pg-1",
            status="RUNNING",
            total_cost_rmb=Decimal("12.3456"),
            suspended_since_iso=(now_dt + timedelta(seconds=30)).isoformat(),
            now=now_dt + timedelta(seconds=35),
        )
        assert updated.total_cost_rmb == "12.3456"
        assert updated.suspended_since_iso is not None
        assert datetime.fromisoformat(updated.suspended_since_iso) == now_dt + timedelta(seconds=30)

        with pytest.raises(TenantIsolationViolationError):
            state.get_task_for_tenant("task-pg-1", tenant_id="tenant_b")
    finally:
        state.close()
        auth.close()


def test_04_pg_vault_bytea_encryption_nonce_uniqueness_and_aad(pg_test_url: str) -> None:
    master_key = CredentialVault.generate_master_key()
    vault = CredentialVault(master_key=master_key, database_url=pg_test_url)
    try:
        now = datetime.now(UTC)
        vault.register_authorization(
            authorization_id="auth-pg-1",
            grantor_name="财务总监",
            grantee_role="OPERATOR",
            allowlist_profile_id="builtin_range",
            valid_from=now - timedelta(days=1),
            valid_until=now + timedelta(days=30),
            max_single_amount_yuan=Decimal("99999.99"),
            now=now,
        )
        secret_pw = "SuperSecret!Pg#2026"
        vault.store_credential(
            credential_id="cred-pg-1",
            display_name="PG凭证",
            allowlist_profile_id="builtin_range",
            authorization_id="auth-pg-1",
            login_url_pattern="/login",
            username="op_user_01",
            password=secret_pw,
        )

        # Raw BYTEA check: zero plaintext + distinct 12B nonces
        with vault._engine.connect() as conn:
            rows = conn.execute(
                text("SELECT field_name, ciphertext, nonce FROM vault.vault_secret_fields WHERE credential_id = 'cred-pg-1'")
            ).fetchall()
        assert len(rows) == 2
        nonces = {bytes(r[2]) for r in rows}
        assert len(nonces) == 2
        assert all(len(n) == 12 for n in nonces)
        assert all(b"SuperSecret" not in bytes(r[1]) and b"op_user_01" not in bytes(r[1]) for r in rows)

        from core.domain_allowlist import DomainAllowlistGuard
        guard = DomainAllowlistGuard()
        plain, _ = vault.resolve_secret_for_injection(
            "cred-pg-1",
            field_name="password",
            target_url="http://127.0.0.1:18900/login",
            # W13.4：历史 OPERATOR 授权的凭证对两角色 USER 单向等价放行
            actor_role="USER",
            task_id="t-pg",
            allowlist_guard=guard,
            now=now,
        )
        assert plain == secret_pw

        # Tamper ciphertext in PG BYTEA -> must raise VaultIntegrityError
        with vault._engine.begin() as conn:
            ct = bytes(rows[0][1])
            tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
            conn.execute(
                text("UPDATE vault.vault_secret_fields SET ciphertext = :ct WHERE credential_id = 'cred-pg-1' AND field_name = :fn"),
                {"ct": tampered, "fn": rows[0][0]},
            )
        with pytest.raises(VaultIntegrityError):
            vault.get_forbidden_secrets("cred-pg-1")
    finally:
        vault.close()


def test_05_pg_script_store_lifecycle_and_partial_unique_indexes(pg_test_url: str, tmp_path: Path) -> None:
    store = DistilledScriptStore(base_dir=tmp_path / "scripts", database_url=pg_test_url)
    try:
        v1 = store.save_draft(_sample_script(version=1))
        assert v1.version == 1
        pub_v1, prev, swept = store.apply_publish_transition("t1", "s1", 1)
        assert pub_v1.status == "PUBLISHED"
        assert prev is None and swept == []

        v2 = store.save_draft(_sample_script(version=2, action_value_template="{{param.remark2}}"))
        pub_v2, prev2, _ = store.apply_publish_transition("t1", "s1", v2.version)
        assert pub_v2.status == "PUBLISHED"
        assert prev2 == 1
        assert store.load_version_verified("t1", "s1", 1).status == "SUPERSEDED"

        rb_v1, prev_rb, _ = store.apply_rollback_transition("t1", "s1", 1)
        assert rb_v1.status == "PUBLISHED"
        assert prev_rb == 2
        assert store.load_version_verified("t1", "s1", 2).status == "ROLLED_BACK"

        # Physical partial unique index blocks inserting a second PUBLISHED row for same (tenant_id, script_id)
        assert store.engine is not None
        with pytest.raises(IntegrityError):
            with store.engine.begin() as conn:
                conn.execute(
                    text("UPDATE scripts.script_versions SET status = 'PUBLISHED' WHERE tenant_id = 't1' AND script_id = 's1' AND version = 2")
                )
    finally:
        store.close()


def test_06_pg_script_store_proposal_dedup_and_source_trace_ttl(pg_test_url: str, tmp_path: Path) -> None:
    store = DistilledScriptStore(base_dir=tmp_path / "scripts", database_url=pg_test_url)
    try:
        now = datetime.now(UTC)
        old_rec = TaskSourceTraceRecord(
            task_id="task-old",
            tenant_id="t1",
            profile_id="builtin_range",
            credential_id=None,
            origin_script_id=None,
            origin_script_version=None,
            has_replay_steps=False,
            status="COMPLETED",
            security_reason="",
            amount_columns=("金额",),
            quantity_columns=(),
            expected_fields=(),
            attachments_meta=(),
            trace=(),
            created_at_iso=(now - timedelta(days=45)).isoformat(),
        )
        fresh_rec = TaskSourceTraceRecord(
            **{**old_rec.__dict__, "task_id": "task-fresh", "created_at_iso": now.isoformat()}
        )
        store.save_task_source_trace(old_rec)
        store.save_task_source_trace(fresh_rec)
        pruned = store.prune_expired_source_traces(30, now=now)
        assert pruned == 1
        assert store.get_task_source_trace("task-fresh", tenant_id="t1").task_id == "task-fresh"

        store.save_draft(_sample_script(version=1))
        store.apply_publish_transition("t1", "s1", 1)

        p1_in = _sample_script(version=2, status="PROPOSAL_PENDING", parent_version=1, action_value_template="{{param.p1}}")
        p1, sup1, dedup1 = store.save_or_deduplicate_proposal(p1_in)
        assert not dedup1 and sup1 is None and p1.occurrence_count == 1

        p1_dup_in = _sample_script(version=99, status="PROPOSAL_PENDING", parent_version=1, action_value_template="{{param.p1}}")
        p1_dup, sup2, dedup2 = store.save_or_deduplicate_proposal(p1_dup_in)
        assert dedup2 and sup2 is None and p1_dup.version == p1.version and p1_dup.occurrence_count == 2

        p2_in = _sample_script(version=99, status="PROPOSAL_PENDING", parent_version=1, action_value_template="{{param.p2}}")
        p2, sup3, dedup3 = store.save_or_deduplicate_proposal(p2_in)
        assert not dedup3 and sup3 is not None and sup3.status == "REJECTED"
        assert p2.occurrence_count == 3
    finally:
        store.close()


def test_07_pg_audit_chain_append_verify_and_raw_columns(pg_test_url: str) -> None:
    store = AuditChainStore(database_url=pg_test_url)
    try:
        e1 = store.append_event(
            task_id="task-audit-1",
            actor_role="OPERATOR",
            actor_id="op1",
            event_kind=AuditEventKind.TASK_STARTED,
            payload={"z_key": "last", "a_key": "first"},
            created_at=datetime(2026, 11, 27, 4, 0, 0, tzinfo=UTC),
        )
        e2 = store.append_event(
            task_id="task-audit-1",
            step_index=1,
            actor_role="APPROVER",
            actor_id="apr1",
            event_kind=AuditEventKind.TASK_COMPLETED,
            payload={"receipt": "R-001"},
        )
        assert e1.seq == 1 and e2.seq == 2
        rep = store.verify_chain()
        assert rep.valid and rep.total_entries == 2 and rep.tip_hash == e2.entry_hash

        with store.engine.connect() as conn:
            row = conn.execute(
                text("SELECT created_at, created_at_ts, payload_json FROM audit.audit_chain_entries WHERE seq = 1")
            ).fetchone()
        assert row is not None
        assert row[0] == e1.created_at
        assert row[1] is not None
        assert row[2] == e1.payload_json
    finally:
        store.close()


def test_08_pg_audit_chain_triggers_reject_update_and_delete(pg_test_url: str) -> None:
    store = AuditChainStore(database_url=pg_test_url)
    try:
        store.append_event(task_id="t-trig", event_kind=AuditEventKind.TASK_STARTED)
        with pytest.raises(Exception, match="append-only"):
            with store.engine.begin() as conn:
                conn.execute(
                    text("UPDATE audit.audit_chain_entries SET payload_json = :p WHERE seq = 1"),
                    {"p": '{"x":1}'},
                )

        with pytest.raises(Exception, match="append-only"):
            with store.engine.begin() as conn:
                conn.execute(text("DELETE FROM audit.audit_chain_entries WHERE seq = 1"))
    finally:
        store.close()


def test_09_pg_audit_chain_concurrent_append_advisory_lock(pg_test_url: str) -> None:
    store = AuditChainStore(database_url=pg_test_url)
    try:
        def _worker(idx: int) -> int:
            ent = store.append_event(
                task_id=f"conc-{idx}",
                step_index=idx,
                event_kind=AuditEventKind.ACTION_EXECUTED,
                payload={"worker": idx},
            )
            return ent.seq

        with ThreadPoolExecutor(max_workers=8) as pool:
            seqs = list(pool.map(_worker, range(16)))
        assert sorted(seqs) == list(range(1, 17))
        rep = store.verify_chain()
        assert rep.valid and rep.total_entries == 16
    finally:
        store.close()


def test_10_pg_audit_chain_detects_tamper_after_drop_trigger(pg_test_url: str) -> None:
    store = AuditChainStore(database_url=pg_test_url)
    try:
        store.append_event(task_id="t-tamper", event_kind=AuditEventKind.TASK_STARTED, payload={"n": 1})
        store.append_event(task_id="t-tamper", event_kind=AuditEventKind.ACTION_EXECUTED, payload={"n": 2})
        store.append_event(task_id="t-tamper", event_kind=AuditEventKind.TASK_COMPLETED, payload={"n": 3})

        with store.engine.begin() as conn:
            conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_chain_no_update ON audit.audit_chain_entries"))
            conn.execute(
                text("UPDATE audit.audit_chain_entries SET payload_json = :p WHERE seq = 2"),
                {"p": '{"tamper":true}'},
            )
        store.recreate_schema()

        rep = store.verify_chain()
        assert not rep.valid
        assert rep.first_broken_seq == 2
    finally:
        store.close()


def test_11_pg_migrate_four_sqlite_dbs_dry_run_execute_and_idempotent(pg_test_url: str, tmp_path: Path) -> None:
    sqlite_root = tmp_path / "sqlite_data"
    master_key = CredentialVault.generate_master_key()
    jwt_secret = AuthStore.generate_jwt_secret()
    now = datetime.now(UTC)

    # 1) Populate backend.db (auth + state)
    auth = AuthStore(db_path=sqlite_root / "backend" / "backend.db", jwt_secret=jwt_secret)
    state = BackendStateStore(engine=auth.engine)
    auth.ensure_tenant("t_mig", name="迁移租户", dual_review_enabled=True, dual_review_amount_threshold_yuan=Decimal("1000.00"), now=now)
    u = auth.create_user(tenant_id="t_mig", username="mig_op", password="Password123!", role="OPERATOR", now=now)
    auth.issue_stream_ticket(auth.verify_access_token(auth.issue_access_token(u, now=now)[0], now=now), task_id="task-m1", channel="sse", now=now)
    state.create_task(
        task_id="task-m1",
        tenant_id="t_mig",
        initiator_id=u.user_id,
        initiator_role="OPERATOR",
        profile_id="builtin_range",
        credential_id="cred-m1",
        tier="balanced",
        instruction="迁移测试",
        now=now,
    )
    state.update_task("task-m1", total_cost_rmb=Decimal("3.2100"), now=now)
    state.create_approval(
        approval_id="apr-m1",
        task_id="task-m1",
        tenant_id="t_mig",
        profile_id="builtin_range",
        initiator_id=u.user_id,
        initiator_role="OPERATOR",
        dual_review_required=False,
        target_label="提交",
        page_url="http://127.0.0.1/portal",
        target_semantic={},
        challenge_dict={},
        reconciliation_dict={},
        roi_image_base64="",
        pending_action_dict={},
        expires_at_iso=(now + timedelta(minutes=10)).isoformat(),
        now=now,
    )
    state.bind_vault_resource(resource_type="credential", resource_id="cred-m1", tenant_id="t_mig", now=now)
    state.bind_frame_task(frame_id="frm-m1", task_id="task-m1", tenant_id="t_mig", frame_rel_path="a.webp", now=now)
    spec = AuthorizationSpec(
        authorization_id="auth-m1",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="builtin_range",
        allowed_actions=("login",),
        max_single_amount_yuan=Decimal("8888.00"),
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=10),
        revoked=False,
        created_at=now,
    )
    state.save_authorization_projection("t_mig", spec)
    state.close()
    auth.close()

    # 2) Populate audit.db
    audit = AuditChainStore(db_path=sqlite_root / "audit" / "audit.db")
    audit.append_event(task_id="task-m1", event_kind=AuditEventKind.TASK_STARTED, payload={"tenant_id": "t_mig"}, created_at=now)
    audit.append_event(task_id="task-m1", step_index=1, event_kind=AuditEventKind.TASK_COMPLETED, payload={"tenant_id": "t_mig"}, created_at=now + timedelta(seconds=1))
    audit.close()

    # 3) Populate vault.db
    vault = CredentialVault(sqlite_root / "vault" / "vault.db", master_key=master_key)
    vault.register_authorization(
        authorization_id="auth-m1",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="builtin_range",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=10),
        max_single_amount_yuan=Decimal("8888.00"),
        now=now,
    )
    vault.store_credential(
        credential_id="cred-m1",
        display_name="迁移凭证",
        allowlist_profile_id="builtin_range",
        authorization_id="auth-m1",
        login_url_pattern="/login",
        username="mig_user",
        password="MigSecretPassword!99",
    )
    vault.close()

    # 4) Populate scripts.db
    scripts = DistilledScriptStore(base_dir=sqlite_root / "distilled_scripts")
    scripts.save_task_source_trace(
        TaskSourceTraceRecord(
            task_id="task-m1",
            tenant_id="t_mig",
            profile_id="builtin_range",
            credential_id="cred-m1",
            origin_script_id=None,
            origin_script_version=None,
            has_replay_steps=False,
            status="COMPLETED",
            security_reason="",
            amount_columns=("金额",),
            quantity_columns=(),
            expected_fields=(),
            attachments_meta=(),
            trace=(),
            created_at_iso=now.isoformat(),
        )
    )
    scripts.save_draft(_sample_script(tenant_id="t_mig", script_id="s_mig", version=1))
    scripts.close()

    # Dry-run: must report planned counts without creating tables or inserting rows
    dry_rep = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        dry_run=True,
        vault_master_key=master_key,
    )
    assert dry_rep.dry_run
    assert all(st.pg_rows_after == 0 for st in dry_rep.table_stats)
    assert any(st.table == "script_versions" and st.sqlite_rows == 1 for st in dry_rep.table_stats)

    # Real migration
    rep1 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        dry_run=False,
        vault_master_key=master_key,
    )
    assert rep1.audit_chain_valid is True and rep1.audit_chain_entries == 2
    assert rep1.vault_smoke_checked == 1
    assert rep1.scripts_verified == 1
    assert all(st.pg_rows_after == st.sqlite_rows for st in rep1.table_stats)

    # Second run must be idempotent (0 new inserts, identical row counts)
    rep2 = migrate_sqlite_to_pg(
        sqlite_dir=sqlite_root,
        database_url=pg_test_url,
        dry_run=False,
        vault_master_key=master_key,
    )
    assert all(st.inserted_or_planned == 0 and st.pg_rows_after == st.sqlite_rows for st in rep2.table_stats)

    # Verify setval allows subsequent inserts into identity tables without PK collision
    pg_scripts = DistilledScriptStore(base_dir=sqlite_root / "distilled_scripts", database_url=pg_test_url)
    try:
        v2 = pg_scripts.save_draft(_sample_script(tenant_id="t_mig", script_id="s_mig", version=2, action_value_template="{{param.r2}}"))
        assert v2.version == 2
    finally:
        pg_scripts.close()


def test_12_pg_database_url_resolution_and_zero_pragma_executed(pg_test_url: str, tmp_path: Path) -> None:
    s_empty = AppSettings.from_env({"DATABASE_URL": ""})
    assert s_empty.database_url == ""
    eng_sqlite = create_db_engine(sqlite_path=tmp_path / "local.db", settings=s_empty)
    try:
        assert not is_postgres_engine(eng_sqlite)
    finally:
        eng_sqlite.dispose()

    s_pg = AppSettings.from_env({"DATABASE_URL": pg_test_url, "DB_POOL_SIZE": "3", "DB_MAX_OVERFLOW": "4"})
    eng_pg = create_db_engine(settings=s_pg)
    executed_sql: list[str] = []

    @event.listens_for(eng_pg, "before_cursor_execute")
    def _capture(_conn, _cursor, statement, _params, _context, _executemany) -> None:
        executed_sql.append(statement)

    try:
        assert is_postgres_engine(eng_pg)
        with eng_pg.connect() as conn:
            conn.execute(text("SELECT 1"))
        assert executed_sql
        assert all("PRAGMA" not in sql.upper() for sql in executed_sql)
    finally:
        eng_pg.dispose()


def test_13_vault_master_key_accepts_hex64_and_base64_contract() -> None:
    import base64

    from core.credential_vault import VaultConfigurationError, _decode_master_key

    hex_key = "0123456789abcdef" * 4
    assert len(_decode_master_key(hex_key, "X")) == 32

    b64_key = CredentialVault.generate_master_key()
    assert len(_decode_master_key(b64_key, "X")) == 32

    with pytest.raises(VaultConfigurationError):
        _decode_master_key(base64.urlsafe_b64encode(b"\xff" * 48).decode("ascii"), "X")
