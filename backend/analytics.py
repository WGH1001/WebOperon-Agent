# -*- coding: utf-8 -*-
"""W12 · 租户级只读成本聚合、三档策略、审计时间轴分页与 Vault 只读摘要路由。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status

from backend.models import (
    AnalyticsSummaryResponse,
    AuditChainValidOnlyResponse,
    AuditTimelineEntryResponse,
    AuditTimelineResponse,
    CostSeriesPointResponse,
    CostSeriesResponse,
    TenantCostSourceKind,
    TenantCostStatusKind,
    TierPolicyItemResponse,
    TierPolicyResponse,
    VaultAuthorizationStatus,
    VaultCredentialSummaryItemResponse,
    VaultSummaryResponse,
)
from backend.rbac import (
    PERM_AUDIT_READ,
    assert_owner_or_admin,
    assert_permission,
    authenticate_bearer_request,
    resolve_query_scope,
)
from backend.state_store import TenantIsolationViolationError
from core.audit_models import AuditEventKind
from core.settings import TierMode
from core.tier_controller import TierPolicyStore

if TYPE_CHECKING:
    from backend.app import BackendContext

_COST_QUANT = Decimal("0.0001")
_ALL_TIERS: tuple[TierMode, ...] = ("fast", "balanced", "precision")


def _get_ctx(request: Request) -> BackendContext:
    return request.app.state.backend_ctx


def _parse_iso_utc(raw: str, *, param_name: str) -> datetime:
    clean = str(raw or "").strip()
    if not clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"查询参数 {param_name} 不能为空",
        )
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(clean)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"查询参数 {param_name} 必须为合法 ISO-8601 时间: {raw!r}",
        ) from None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _resolve_required_window(
    from_raw: str | None,
    to_raw: str | None,
) -> tuple[datetime, datetime]:
    now_utc = datetime.now(UTC)
    to_dt = _parse_iso_utc(to_raw, param_name="to") if to_raw is not None else now_utc
    from_dt = _parse_iso_utc(from_raw, param_name="from") if from_raw is not None else (to_dt - timedelta(days=7))
    if from_dt >= to_dt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="查询时间窗口非法：from 必须早于 to",
        )
    return from_dt, to_dt


def _resolve_optional_window(
    from_raw: str | None,
    to_raw: str | None,
) -> tuple[datetime | None, datetime | None]:
    from_dt = _parse_iso_utc(from_raw, param_name="from") if from_raw is not None else None
    to_dt = _parse_iso_utc(to_raw, param_name="to") if to_raw is not None else None
    if from_dt is not None and to_dt is not None and from_dt >= to_dt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="查询时间窗口非法：from 必须早于 to",
        )
    return from_dt, to_dt


def _parse_row_utc(raw: str) -> datetime | None:
    clean = str(raw or "").strip()
    if not clean:
        return None
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(clean)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_cost_decimal(raw: Any) -> Decimal:
    try:
        dec = raw if isinstance(raw, Decimal) else Decimal(str(raw or "0").strip())
    except InvalidOperation:
        return Decimal("0.0000")
    if not dec.is_finite():
        return Decimal("0.0000")
    return dec.quantize(_COST_QUANT, rounding=ROUND_HALF_UP)


def _format_cost(dec: Decimal) -> str:
    return f"{dec.quantize(_COST_QUANT, rounding=ROUND_HALF_UP):.4f}"


def _aggregate_cost_metrics(
    rows: Sequence[Any],
    ledgers_by_task_id: Mapping[str, Any],
) -> tuple[str, str | None, TenantCostStatusKind, int, int, TenantCostSourceKind | None, str | None, int]:
    """按三态口径聚合平台成本与租户估算成本（UNKNOWN > UNMETERED > MEASURED），并输出已计量 BYOK 小计。"""
    platform_total = Decimal("0.0000")
    tenant_total = Decimal("0.0000")
    measured_byok_count = 0
    unmetered_count = 0
    unknown_count = 0

    for row in rows:
        platform_total += _parse_cost_decimal(row.total_cost_rmb)
        ledger = ledgers_by_task_id.get(row.task_id)
        if ledger is None:
            unknown_count += 1
            continue
        if bool(ledger.has_byok_usage):
            status_str = str(ledger.tenant_cost_status or "UNKNOWN")
            if status_str == "MEASURED" and ledger.tenant_cost_rmb not in (None, ""):
                measured_byok_count += 1
                tenant_total += _parse_cost_decimal(ledger.tenant_cost_rmb)
            elif status_str == "UNMETERED":
                unmetered_count += 1
            else:
                unknown_count += 1

    platform_str = _format_cost(platform_total)
    measured_rmb_str = _format_cost(tenant_total) if measured_byok_count > 0 else None
    if unknown_count > 0:
        return platform_str, None, "UNKNOWN", unmetered_count, unknown_count, None, measured_rmb_str, measured_byok_count
    if unmetered_count > 0:
        return platform_str, None, "UNMETERED", unmetered_count, unknown_count, None, measured_rmb_str, measured_byok_count
    if measured_byok_count > 0:
        return platform_str, _format_cost(tenant_total), "MEASURED", 0, 0, "SELF_REPORTED", measured_rmb_str, measured_byok_count
    return platform_str, None, "UNKNOWN", 0, 0, None, None, 0


def _filter_tenant_tasks_in_window(
    ctx: BackendContext,
    tenant_id: str,
    *,
    from_dt: datetime,
    to_dt: datetime,
    initiator_id: str | None = None,
) -> list[tuple[Any, datetime]]:
    rows = ctx.state_store.list_tasks(tenant_id, initiator_id=initiator_id)
    matched: list[tuple[Any, datetime]] = []
    for row in rows:
        if str(getattr(row, "orchestration_mode", "SINGLE") or "SINGLE") == "PARENT_DAG":
            continue
        created_utc = _parse_row_utc(getattr(row, "created_at_iso", ""))
        if created_utc is None:
            continue
        if from_dt <= created_utc < to_dt:
            matched.append((row, created_utc))
    return matched


def _compute_authorization_status(
    auth_row: Any,
    *,
    now_utc: datetime,
) -> VaultAuthorizationStatus:
    if bool(auth_row.revoked):
        return "REVOKED"
    valid_from = _parse_row_utc(auth_row.valid_from_iso)
    valid_until = _parse_row_utc(auth_row.valid_until_iso)
    if valid_from is not None and now_utc < valid_from:
        return "NOT_YET_VALID"
    if valid_until is not None and now_utc > valid_until:
        return "EXPIRED"
    return "ACTIVE"


def register_analytics_routes(app: FastAPI) -> None:
    """向 FastAPI 应用注册 W12 五个租户只读 GET 端点。"""

    @app.get("/api/v1/analytics/summary", response_model=AnalyticsSummaryResponse)
    def get_analytics_summary(
        request: Request,
        from_iso: str | None = Query(default=None, alias="from"),
        to_iso: str | None = Query(default=None, alias="to"),
        scope: str = Query(default="own"),
        user=Depends(authenticate_bearer_request),
    ) -> AnalyticsSummaryResponse:
        assert_permission(user, PERM_AUDIT_READ)
        eff_scope = resolve_query_scope(user, scope)
        initiator_filter = user.user_id if eff_scope == "own" else None
        ctx = _get_ctx(request)
        from_dt, to_dt = _resolve_required_window(from_iso, to_iso)
        matched = _filter_tenant_tasks_in_window(
            ctx,
            user.tenant_id,
            from_dt=from_dt,
            to_dt=to_dt,
            initiator_id=initiator_filter,
        )
        matched_rows = [row for row, _ in matched]
        ledgers_by_task_id = ctx.state_store.list_task_cost_ledgers_map(
            user.tenant_id,
            [row.task_id for row in matched_rows],
        )

        status_counts: dict[str, int] = {}
        tier_counts: dict[str, int] = {}
        steps_total = 0
        vision_calls = 0
        ax_tree_steps = 0
        total_tokens = 0

        for row in matched_rows:
            st = str(row.status)
            status_counts[st] = status_counts.get(st, 0) + 1
            tier = str(row.tier)
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
            s_used = max(0, int(row.steps_used or 0))
            v_used = max(0, int(row.vision_calls_used or 0))
            steps_total += s_used
            vision_calls += v_used
            ax_tree_steps += max(0, s_used - v_used)
            total_tokens += max(0, int(getattr(row, "total_tokens", 0) or 0))

        (
            platform_cost_rmb,
            tenant_cost_rmb,
            tenant_cost_status,
            tenant_cost_unmetered_count,
            tenant_cost_unknown_count,
            tenant_cost_source,
            tenant_cost_measured_rmb,
            tenant_cost_measured_count,
        ) = _aggregate_cost_metrics(matched_rows, ledgers_by_task_id)

        allowed_replay_ids: set[str] | None = None
        if eff_scope == "own":
            allowed_replay_ids = {
                r.task_id for r in ctx.state_store.list_tasks(user.tenant_id, initiator_id=user.user_id)
            }
        replay_task_count = ctx.script_store.count_replay_source_traces(
            user.tenant_id,
            from_dt=from_dt,
            to_dt=to_dt,
            allowed_task_ids=allowed_replay_ids,
        )
        scripts = ctx.script_store.list_scripts(
            user.tenant_id,
            created_by_user_id=initiator_filter,
        )
        script_count = len(scripts)
        proposal_count = sum(1 for item in scripts if item.get("pending_proposal_version") is not None)

        return AnalyticsSummaryResponse(
            from_iso=from_dt.isoformat(),
            to_iso=to_dt.isoformat(),
            timezone="UTC",
            total_tasks=len(matched),
            status_counts=status_counts,
            tier_counts=tier_counts,
            total_cost_rmb=platform_cost_rmb,
            platform_cost_rmb=platform_cost_rmb,
            tenant_cost_rmb=tenant_cost_rmb,
            tenant_cost_status=tenant_cost_status,
            tenant_cost_unmetered_count=tenant_cost_unmetered_count,
            tenant_cost_unknown_count=tenant_cost_unknown_count,
            tenant_cost_source=tenant_cost_source,
            tenant_cost_measured_rmb=tenant_cost_measured_rmb,
            tenant_cost_measured_count=tenant_cost_measured_count,
            steps_total=steps_total,
            ax_tree_steps=ax_tree_steps,
            vision_calls=vision_calls,
            total_tokens=total_tokens,
            replay_task_count=replay_task_count,
            script_count=script_count,
            proposal_count=proposal_count,
        )

    @app.get("/api/v1/analytics/cost-series", response_model=CostSeriesResponse)
    def get_analytics_cost_series(
        request: Request,
        from_iso: str | None = Query(default=None, alias="from"),
        to_iso: str | None = Query(default=None, alias="to"),
        granularity: str = Query(default="day"),
        scope: str = Query(default="own"),
        user=Depends(authenticate_bearer_request),
    ) -> CostSeriesResponse:
        assert_permission(user, PERM_AUDIT_READ)
        eff_scope = resolve_query_scope(user, scope)
        initiator_filter = user.user_id if eff_scope == "own" else None
        if granularity != "day":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"不支持的分桶粒度 {granularity!r}，仅支持 'day'",
            )
        ctx = _get_ctx(request)
        from_dt, to_dt = _resolve_required_window(from_iso, to_iso)
        matched = _filter_tenant_tasks_in_window(
            ctx,
            user.tenant_id,
            from_dt=from_dt,
            to_dt=to_dt,
            initiator_id=initiator_filter,
        )
        ledgers_by_task_id = ctx.state_store.list_task_cost_ledgers_map(
            user.tenant_id,
            [row.task_id for row, _ in matched],
        )

        buckets: dict[str, list[Any]] = {}
        for row, created_utc in matched:
            day_start = created_utc.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()
            buckets.setdefault(day_start, []).append(row)

        points: list[CostSeriesPointResponse] = []
        for day_key, bucket_rows in sorted(buckets.items(), key=lambda kv: kv[0]):
            (
                platform_cost_rmb,
                tenant_cost_rmb,
                tenant_cost_status,
                tenant_cost_unmetered_count,
                tenant_cost_unknown_count,
                tenant_cost_source,
                tenant_cost_measured_rmb,
                tenant_cost_measured_count,
            ) = _aggregate_cost_metrics(bucket_rows, ledgers_by_task_id)
            points.append(
                CostSeriesPointResponse(
                    bucket_start=day_key,
                    task_count=len(bucket_rows),
                    cost_rmb=platform_cost_rmb,
                    platform_cost_rmb=platform_cost_rmb,
                    tenant_cost_rmb=tenant_cost_rmb,
                    tenant_cost_status=tenant_cost_status,
                    tenant_cost_unmetered_count=tenant_cost_unmetered_count,
                    tenant_cost_unknown_count=tenant_cost_unknown_count,
                    tenant_cost_source=tenant_cost_source,
                    tenant_cost_measured_rmb=tenant_cost_measured_rmb,
                    tenant_cost_measured_count=tenant_cost_measured_count,
                )
            )
        return CostSeriesResponse(
            from_iso=from_dt.isoformat(),
            to_iso=to_dt.isoformat(),
            granularity="day",
            timezone="UTC",
            points=points,
        )

    @app.get("/api/v1/analytics/tier-policy", response_model=TierPolicyResponse)
    def get_analytics_tier_policy(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TierPolicyResponse:
        assert_permission(user, PERM_AUDIT_READ)
        ctx = _get_ctx(request)
        policy_store = TierPolicyStore(ctx.settings.tier_budgets_path)
        items: list[TierPolicyItemResponse] = []
        for tier in _ALL_TIERS:
            spec = policy_store.get_spec(tier)
            items.append(
                TierPolicyItemResponse(
                    tier=spec.tier,
                    description=spec.description,
                    max_steps=spec.max_steps,
                    max_vision_calls=spec.max_vision_calls,
                    max_consecutive_heals=spec.max_consecutive_heals,
                    max_total_tokens=spec.max_total_tokens,
                    max_cost_rmb=_format_cost(spec.max_cost_rmb),
                    step_timeout_sec=spec.step_timeout_sec,
                    stagnation_threshold=spec.stagnation_threshold,
                    allow_proactive_vision=spec.allow_proactive_vision,
                    vision_mode=spec.vision_mode,
                )
            )
        return TierPolicyResponse(default_tier=ctx.settings.default_tier, tiers=items)

    @app.get("/api/v1/audit/timeline", response_model=AuditTimelineResponse)
    def get_audit_timeline(
        request: Request,
        limit: int = Query(default=50, ge=1, le=100),
        before_seq: int | None = Query(default=None, ge=1),
        from_iso: str | None = Query(default=None, alias="from"),
        to_iso: str | None = Query(default=None, alias="to"),
        task_id: str | None = Query(default=None),
        event_kind: str | None = Query(default=None),
        q: str | None = Query(default=None),
        scope: str = Query(default="own"),
        user=Depends(authenticate_bearer_request),
    ) -> AuditTimelineResponse:
        assert_permission(user, PERM_AUDIT_READ)
        eff_scope = resolve_query_scope(user, scope)
        ctx = _get_ctx(request)
        from_dt, to_dt = _resolve_optional_window(from_iso, to_iso)

        clean_event_kind: str | None = None
        if event_kind is not None and event_kind.strip():
            try:
                clean_event_kind = AuditEventKind(event_kind.strip()).value
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"未知审计事件类型 event_kind={event_kind!r}",
                ) from None

        clean_task_id = task_id.strip() if task_id and task_id.strip() else None
        # W13.4.1：own 模式显式按 task_id 查询时，同租户他人任务必须 403 并写 OWNER_ISOLATION_VIOLATION，
        # 与其它按 ID 只读入口同一口径；不存在的 task_id 仍返回空列表，跨租户走租户隔离告警。
        if eff_scope == "own" and clean_task_id is not None:
            try:
                target_task = ctx.state_store.get_task_for_tenant(clean_task_id, tenant_id=user.tenant_id)
            except KeyError:
                target_task = None
            except TenantIsolationViolationError as exc:
                from backend.app import _handle_tenant_violation

                raise _handle_tenant_violation(
                    ctx,
                    user.tenant_id,
                    user.user_id,
                    user.role,
                    exc,
                    task_id=clean_task_id,
                ) from None
            if target_task is not None:
                assert_owner_or_admin(
                    user,
                    target_task.initiator_id,
                    resource_label="任务审计时间轴",
                    resource_id=target_task.task_id,
                )
        allowed_task_ids: set[str] | None = None
        if eff_scope == "own":
            allowed_task_ids = {
                t.task_id for t in ctx.state_store.list_tasks(user.tenant_id, initiator_id=user.user_id)
            }
        entries, next_before_seq, chain_valid = ctx.audit_gateway.list_tenant_audit_entries(
            tenant_id=user.tenant_id,
            limit=limit,
            before_seq=before_seq,
            from_dt=from_dt,
            to_dt=to_dt,
            task_id=clean_task_id,
            event_kind=clean_event_kind,
            allowed_task_ids=allowed_task_ids,
            exclude_security_alerts=(eff_scope == "own"),
            q=q,
        )

        return AuditTimelineResponse(
            from_iso=from_dt.isoformat() if from_dt is not None else None,
            to_iso=to_dt.isoformat() if to_dt is not None else None,
            timezone="UTC",
            entries=[
                AuditTimelineEntryResponse(
                    seq=e.seq,
                    event_id=e.event_id,
                    task_id=e.task_id,
                    step_index=e.step_index,
                    event_kind=e.event_kind.value,
                    actor_role=e.actor_role,
                    actor_id=e.actor_id,
                    target_url=e.target_url,
                    created_at=e.created_at,
                    created_at_ts=e.created_at_ts.isoformat() if e.created_at_ts is not None else None,
                    entry_hash=e.entry_hash,
                    prev_hash=e.prev_hash,
                    frame_id=e.frame_id,
                )
                for e in entries
            ],
            next_before_seq=next_before_seq,
            chain_verification=AuditChainValidOnlyResponse(valid=chain_valid),
        )

    @app.get("/api/v1/vault/summary", response_model=VaultSummaryResponse)
    def get_vault_summary(
        request: Request,
        profile_id: str | None = Query(default=None),
        user=Depends(authenticate_bearer_request),
    ) -> VaultSummaryResponse:
        assert_permission(user, PERM_AUDIT_READ)
        ctx = _get_ctx(request)
        owned_creds, owned_auths = ctx.state_store.list_vault_resource_ids_for_tenant(user.tenant_id)
        if not owned_creds or not owned_auths:
            return VaultSummaryResponse(tenant_id=user.tenant_id, total_count=0, credentials=[])

        clean_profile = profile_id.strip() if profile_id and profile_id.strip() else None
        all_creds = ctx.vault.list_credentials(profile_id=clean_profile)
        candidate_creds = [
            cred
            for cred in all_creds
            if cred.credential_id in owned_creds and cred.authorization_id in owned_auths
        ]
        if not candidate_creds:
            return VaultSummaryResponse(tenant_id=user.tenant_id, total_count=0, credentials=[])

        auth_ids = sorted({cred.authorization_id for cred in candidate_creds})
        auth_by_id = ctx.state_store.list_tenant_authorizations_map_readonly(
            user.tenant_id,
            auth_ids,
        )

        now_utc = datetime.now(UTC)
        items: list[VaultCredentialSummaryItemResponse] = []
        for cred in sorted(candidate_creds, key=lambda c: c.credential_id):
            auth_row = auth_by_id.get(cred.authorization_id)
            if auth_row is None:
                continue
            items.append(
                VaultCredentialSummaryItemResponse(
                    credential_id=cred.credential_id,
                    display_name=cred.display_name,
                    allowlist_profile_id=cred.allowlist_profile_id,
                    authorization_id=cred.authorization_id,
                    login_url_pattern=cred.login_url_pattern,
                    allowed_roles=list(cred.allowed_roles),
                    authorization_status=(
                        "REVOKED"
                        if bool(getattr(cred, "revoked", False))
                        else _compute_authorization_status(auth_row, now_utc=now_utc)
                    ),
                )
            )

        return VaultSummaryResponse(
            tenant_id=user.tenant_id,
            total_count=len(items),
            credentials=items,
        )
