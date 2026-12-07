# -*- coding: utf-8 -*-
"""W29.5 · 批量单行异步/同步并发重放、锁内重读防竞态、审计外置回滚与停靠过期保护测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.batch_manager import BatchValidationError
from core.planner_models import AgentRunState
from tests.test_w13_1_batch_cancel_live_l3 import (
    _auth_hdr,
    _build_app,
    _login,
    _make_l3_packet,
    _make_run_state,
    _portal_run,
    _seed_tenant_users,
)


def _create_two_parked_rows_batch(
    app: Any,
    client: TestClient,
    *,
    op_user: Any,
    csv_text: str = "req\nHIT_L3_A\nHIT_L3_B\n",
) -> str:
    ctx = app.state.backend_ctx

    async def _park_run(_session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        inst = kwargs["instruction"]
        return _make_run_state(
            task_id=tid,
            status="PENDING_HUMAN_APPROVAL",
            instruction=inst,
            credential_id=kwargs.get("credential_id"),
            pending_l3_packet=_make_l3_packet(tid, ctx.executor.approval_authority),
            tenant_id=kwargs["tenant_id"],
        )

    orig_run = ctx.orchestrator.run_task
    ctx.orchestrator.run_task = _park_run  # type: ignore[method-assign]
    try:
        batch = ctx.batch_manager.create_batch(
            user=op_user,
            filename="parked.csv",
            raw_bytes=csv_text.encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)
    finally:
        ctx.orchestrator.run_task = orig_run  # type: ignore[method-assign]
    return batch.batch_id


def test_w29_5_01_async_replay_returns_running_immediately_and_blocks_duplicate(
    tmp_path: Path,
) -> None:
    app, _pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", BATCH_MAX_CONCURRENCY="1")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None

        bid = _create_two_parked_rows_batch(
            app,
            client,
            op_user=op_user,
            csv_text="req\nHIT_L3_A\nPENDING_OK\n",
        )

        # Row 1 parked on L3, Row 2 parked on L3 or run; hold replay behind an async Event
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _gated_run(_session: Any, **kwargs: Any) -> AgentRunState:
            entered.set()
            await release.wait()
            return _make_run_state(
                task_id=kwargs["task_id"],
                status="COMPLETED",
                instruction=kwargs["instruction"],
                receipt_summary={"receipt_no": "R-ASYNC-1"},
                tenant_id=kwargs["tenant_id"],
            )

        ctx.orchestrator.run_task = _gated_run  # type: ignore[method-assign]

        r1 = client.post(
            f"/api/v1/batches/{bid}/items/1/replay?wait_for_completion=false",
            headers=_auth_hdr(tok_op),
        )
        assert r1.status_code == 200, r1.text
        assert r1.json()["status"] == "RUNNING"
        assert r1.json()["attempts"] == 2

        _portal_run(client, entered.wait)
        assert len(ctx.batch_manager._active_workers) == 1
        assert len(ctx.batch_manager._replaying_item_ids) == 1

        # Concurrent duplicate replay on the same row -> 409 ITEM_ALREADY_RUNNING
        r_dup = client.post(
            f"/api/v1/batches/{bid}/items/1/replay?wait_for_completion=false",
            headers=_auth_hdr(tok_op),
        )
        assert r_dup.status_code == 409
        assert r_dup.json()["error_code"] == "ITEM_ALREADY_RUNNING"

        # Scheduler tick obeys active concurrency budget (effective_concurrency == 1)
        dispatched = _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        assert dispatched == 0

        release.set()
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        assert len(ctx.batch_manager._active_workers) == 0
        assert len(ctx.batch_manager._replaying_item_ids) == 0
        final_item = ctx.state_store.get_batch_item_by_row(bid, 1, tenant_id="tenant_a")
        assert final_item.status == "COMPLETED"


def test_w29_5_02_sync_and_async_replay_share_concurrency_budget_and_default_is_sync(
    tmp_path: Path,
) -> None:
    app, _pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="1", BATCH_MAX_CONCURRENCY="1")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None

        bid = _create_two_parked_rows_batch(app, client, op_user=op_user)

        async def _verify() -> None:
            entered = asyncio.Event()
            release = asyncio.Event()

            async def _slow_run(_session: Any, **kwargs: Any) -> AgentRunState:
                entered.set()
                await release.wait()
                return _make_run_state(
                    task_id=kwargs["task_id"],
                    status="COMPLETED",
                    instruction=kwargs["instruction"],
                    receipt_summary={"ok": "1"},
                    tenant_id=kwargs["tenant_id"],
                )

            ctx.orchestrator.run_task = _slow_run  # type: ignore[method-assign]

            # Launch synchronous replay (wait_for_completion=True) in a background task -> holds the 1 concurrency slot
            sync_task = asyncio.create_task(
                ctx.batch_manager.replay_item(bid, 1, user=op_user, wait_for_completion=True)
            )
            await entered.wait()

            # Synchronous replay on row 2 MUST hit 409 BATCH_CONCURRENCY_FULL instead of bypassing concurrency cap
            with pytest.raises(BatchValidationError) as exc_sync:
                await ctx.batch_manager.replay_item(bid, 2, user=op_user, wait_for_completion=True)
            assert exc_sync.value.status_code == 409
            assert exc_sync.value.error_code == "BATCH_CONCURRENCY_FULL"

            # Async replay on row 2 MUST ALSO hit 409 BATCH_CONCURRENCY_FULL
            with pytest.raises(BatchValidationError) as exc_async:
                await ctx.batch_manager.replay_item(bid, 2, user=op_user, wait_for_completion=False)
            assert exc_async.value.status_code == 409
            assert exc_async.value.error_code == "BATCH_CONCURRENCY_FULL"

            release.set()
            res1 = await sync_task
            assert res1.status == "COMPLETED"

        _portal_run(client, _verify)

        # Default endpoint (no wait_for_completion param) remains synchronous for backward compatibility
        async def _quick_done(_session: Any, **kwargs: Any) -> AgentRunState:
            return _make_run_state(
                task_id=kwargs["task_id"],
                status="COMPLETED",
                instruction=kwargs["instruction"],
                receipt_summary={"ok": "default_sync"},
                tenant_id=kwargs["tenant_id"],
            )

        ctx.orchestrator.run_task = _quick_done  # type: ignore[method-assign]
        r_default = client.post(
            f"/api/v1/batches/{bid}/items/2/replay",
            headers=_auth_hdr(tok_op),
        )
        assert r_default.status_code == 200, r_default.text
        assert r_default.json()["status"] == "COMPLETED"


def test_w29_5_03_lock_reread_prevents_race_and_audit_outside_lock_rolls_back(
    tmp_path: Path,
) -> None:
    app, _pool = _build_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", BATCH_MAX_CONCURRENCY="2")
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None

        bid = _create_two_parked_rows_batch(app, client, op_user=op_user)

        # 1) Lock re-read: while caller waits on _worker_lock, row 1 flips to RUNNING -> rejected cleanly
        async def _verify_race() -> None:
            row1 = ctx.state_store.get_batch_item_by_row(bid, 1, tenant_id="tenant_a")
            async with ctx.batch_manager._worker_lock:
                pending = asyncio.create_task(
                    ctx.batch_manager.replay_item(bid, 1, user=op_user, wait_for_completion=False)
                )
                await asyncio.sleep(0)
                ctx.state_store.update_batch_item_and_recompute(row1.item_id, status="RUNNING", suspended_kind="")
            with pytest.raises(BatchValidationError) as exc_race:
                await pending
            assert exc_race.value.status_code == 409
            assert exc_race.value.error_code == "ITEM_ALREADY_RUNNING"
            # Restore row 1 back to L3_PARKED for rollback test
            ctx.state_store.update_batch_item_and_recompute(
                row1.item_id,
                status="SUSPENDED",
                suspended_kind="L3_PARKED",
                attempts=1,
            )

            # 2) Audit executes OUTSIDE _worker_lock; audit error restores item status and releases slot/dedup set
            lock_state_in_audit: list[bool] = []
            orig_audit = ctx.batch_manager._append_batch_audit

            def _failing_audit(*args: Any, **kwargs: Any) -> None:
                lock_state_in_audit.append(ctx.batch_manager._worker_lock.locked())
                raise RuntimeError("simulated audit failure")

            ctx.batch_manager._append_batch_audit = _failing_audit  # type: ignore[method-assign]
            try:
                with pytest.raises(RuntimeError, match="simulated audit failure"):
                    await ctx.batch_manager.replay_item(bid, 1, user=op_user, wait_for_completion=False)
            finally:
                ctx.batch_manager._append_batch_audit = orig_audit  # type: ignore[method-assign]

            assert lock_state_in_audit == [False]
            assert len(ctx.batch_manager._active_workers) == 0
            assert len(ctx.batch_manager._replaying_item_ids) == 0
            rolled_back = ctx.state_store.get_batch_item_by_row(bid, 1, tenant_id="tenant_a")
            assert rolled_back.status == "SUSPENDED"
            assert rolled_back.suspended_kind == "L3_PARKED"
            assert rolled_back.attempts == 1

        _portal_run(client, _verify_race)


def test_w29_5_04_expire_parked_batch_items_excludes_pending_fresh_l3_approval(
    tmp_path: Path,
) -> None:
    app, _pool = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenant_users(app, "tenant_a")

    with TestClient(app) as client:
        _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None

        bid = _create_two_parked_rows_batch(app, client, op_user=op_user)
        item1 = ctx.state_store.get_batch_item_by_row(bid, 1, tenant_id="tenant_a")
        item2 = ctx.state_store.get_batch_item_by_row(bid, 2, tenant_id="tenant_a")

        past_dt = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        ctx.state_store.update_batch_item_and_recompute(
            item1.item_id,
            status="SUSPENDED",
            suspended_kind="L3_PARKED",
            error_code="",
            now=past_dt,
        )
        ctx.state_store.update_batch_item_and_recompute(
            item2.item_id,
            status="SUSPENDED",
            suspended_kind="L3_PARKED",
            error_code="PENDING_FRESH_L3_APPROVAL",
            now=past_dt,
        )

        future_dt = past_dt + timedelta(hours=2)
        expired_ids = ctx.state_store.expire_parked_batch_items(parked_ttl_sec=60, now=future_dt)
        assert expired_ids == [item1.item_id]

        after1 = ctx.state_store.get_batch_item_by_row(bid, 1, tenant_id="tenant_a")
        after2 = ctx.state_store.get_batch_item_by_row(bid, 2, tenant_id="tenant_a")
        assert after1.status == "EXPIRED"
        assert after1.error_code == "PARKED_TTL_EXPIRED"
        assert after2.status == "SUSPENDED"
        assert after2.suspended_kind == "L3_PARKED"
        assert after2.error_code == "PENDING_FRESH_L3_APPROVAL"
