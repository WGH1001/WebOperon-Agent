# -*- coding: utf-8 -*-
"""W10 · 0-Token 混合回放自愈引擎：全量走 ActionExecutor/SafetyGate、出口占位扫描、失配原地自愈与提案生成。"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from core.action_executor import ActionExecutor
from core.attachment_parser import AttachmentParser
from core.blind_injector import BlindCredentialInjector
from core.browser_pool import BrowserSession
from core.credential_vault import AuthorizationSpec, CredentialVault, VaultCredentialSummary
from core.executor_models import (
    ApprovalSignature,
    BrowserAction,
    ExecutionResult,
    FieldExpectation,
)
from core.perception_models import AXNode, AXSnapshot
from core.planner_models import (
    AgentRunState,
    AttachmentSummary,
    HealFeedback,
    StepTraceRecord,
)
from core.safety_gate import SafetyGateBlockedError
from core.script_models import (
    REPLAYABLE_ACTIONS,
    DistilledScriptVersion,
    DistilledStep,
    HybridReplayState,
    ReplayBlockReason,
    ReplayFallbackReason,
    SemanticLocator,
    build_attachment_meta,
)
from core.script_store import DistilledScriptStore, ScriptIntegrityTamperedError
from core.settings import TierMode
from core.task_planner import (
    AgentOrchestrator,
    TaskAuditCallback,
    TaskEventCallback,
    _emit_audit,
    _emit_event,
    get_beijing_date_context,
)
from core.tier_controller import TierCircuitBreaker

_ZERO = Decimal("0.0000")
_CENT = Decimal("0.01")
_VAULT_ANY_RE = re.compile(r"\{\{vault\.([A-Za-z0-9_\-]+)\.([A-Za-z0-9_\-]+)\}\}")
_VAULT_FIELD_RE = re.compile(r"^\{\{vault_field\.([A-Za-z0-9_\-]+)\}\}$")
_PARAM_SLOT_RE = re.compile(r"^\{\{param\.([A-Za-z0-9_\-]+)\}\}$")
_ATT_SLOT_RE = re.compile(r"^\{\{attachment\.(\d+)\}\}$")
_DATE_MACRO_RE = re.compile(r"\{\{date\.(today|yesterday|month_start|prev_month_start|prev_month_end)\}\}")
_BRACE_RE = re.compile(r"\{\{|\}\}")


def resolve_dynamic_date_macros(text: str, *, now: datetime | None = None) -> str:
    """W34 · 按当前北京时间（Asia/Shanghai）确定性解析动态日期宏。"""
    raw = str(text or "")
    if "{{date." not in raw:
        return raw
    date_ctx = get_beijing_date_context(now)
    return _DATE_MACRO_RE.sub(lambda m: date_ctx[m.group(1)], raw)


@dataclass(frozen=True)
class ReplayL3DecisionPhaseOutcome:
    """混合回放模式 L3 审批 Phase A 输出；供同步兼容路径与异步后台续跑共用。"""

    replay_state: HybridReplayState
    needs_continuation: bool = False
    initial_heal: HealFeedback | None = None


def _url_path(raw: str) -> str:
    clean = (raw or "").strip()
    if not clean:
        return ""
    return urlparse(clean).path or "/"


def _match_semantic_node(
    snap: AXSnapshot,
    locator: SemanticLocator,
) -> tuple[AXNode | None, ReplayFallbackReason | None]:
    role_target = (locator.role or "").strip().lower()
    name_target = (locator.accessible_name or "").strip()
    testid_target = (locator.testid or "").strip()

    candidates: list[AXNode] = []
    for n in snap.nodes:
        if n.disabled:
            continue
        if role_target and (n.role or "").strip().lower() != role_target:
            continue
        node_name = (n.name or n.placeholder or "").strip()
        if name_target:
            if node_name != name_target:
                continue
        elif testid_target:
            if (n.testid or "").strip() != testid_target:
                continue
        candidates.append(n)

    if len(candidates) > 1 and testid_target:
        narrowed = [n for n in candidates if (n.testid or "").strip() == testid_target]
        if narrowed:
            candidates = narrowed

    if len(candidates) == 0:
        return None, "NODE_NOT_FOUND"
    if len(candidates) > 1:
        return None, "AMBIGUOUS_MATCH"
    return candidates[0], None


class HybridReplayRunner:
    """严格经由 ActionExecutor + SafetyGate 的 0-Token 混合回放运行器。"""

    def __init__(
        self,
        *,
        action_executor: ActionExecutor,
        orchestrator: AgentOrchestrator,
        script_store: DistilledScriptStore,
        attachment_parser: AttachmentParser | None = None,
        vault: CredentialVault | None = None,
    ) -> None:
        self.action_executor = action_executor
        self.orchestrator = orchestrator
        self.script_store = script_store
        self.attachment_parser = attachment_parser or AttachmentParser()
        self.vault = vault or action_executor.vault

    def _require_authorization(
        self,
        credential_id: str | None,
        authorization: AuthorizationSpec | None,
    ) -> None:
        if credential_id and authorization is None:
            raise SafetyGateBlockedError(
                "回放或自愈任务绑定了 credential_id，严禁缺少 AuthorizationSpec（authorization=None）"
            )

    def _get_cred_summary(self, credential_id: str | None) -> VaultCredentialSummary | None:
        if not credential_id or self.vault is None:
            return None
        return self.vault.get_credential_summary(credential_id)

    @staticmethod
    def _scan_action_for_unresolved_placeholders(
        action: BrowserAction,
        *,
        phase: str,
        allow_business_vault: bool,
        bound_credential_id: str | None,
        allowed_field_names: set[str],
    ) -> bool:
        """
        返回 True 表示存在非法/未物化占位符；False 表示干净放行。
        严格对准 BrowserAction 真实执行字段（排除非执行字段 reason）。
        """
        fields_to_scan: list[tuple[str, str]] = [
            ("value", action.value),
            ("option_label", action.option_label),
            ("file_path", action.file_path),
            ("selector_hint", action.selector_hint),
            ("credential_id", action.credential_id or ""),
        ]
        for idx, exp in enumerate(action.expected_fields):
            fields_to_scan.append((f"expected_fields[{idx}].expected_value", exp.expected_value))

        for fname, val in fields_to_scan:
            text = str(val or "")
            if not _BRACE_RE.search(text):
                continue
            if fname == "value" and action.action == "fill":
                if phase == "AUTH" or allow_business_vault:
                    parsed = BlindCredentialInjector.parse_placeholder(text)
                    if (
                        parsed is not None
                        and bound_credential_id
                        and parsed[0] == bound_credential_id
                        and parsed[1] in allowed_field_names
                    ):
                        continue
            return True
        return False

    def _prepare_and_validate_script(
        self,
        script: DistilledScriptVersion,
        *,
        tenant_id: str,
        profile_id: str,
        credential_id: str | None,
        attachment_paths: Sequence[str],
        script_params: Mapping[str, str],
        extra_expected_fields: Sequence[FieldExpectation],
        now_local: datetime | None = None,
    ) -> tuple[
        list[BrowserAction] | None,
        tuple[FieldExpectation, ...],
        tuple[AttachmentSummary, ...],
        ReplayBlockReason | None,
        ReplayFallbackReason | None,
        str,
        DistilledScriptVersion | None,
    ]:
        # 1) 盘上防篡改校验 + 消除调用方传入对象与落盘快照漂移 + 强制 PUBLISHED 状态门禁
        try:
            verified = self.script_store.load_version_verified(tenant_id, script.script_id, script.version)
        except (ScriptIntegrityTamperedError, KeyError) as exc:
            return None, (), (), "SCRIPT_INTEGRITY_TAMPERED", None, str(exc), None

        if (
            script.script_id != verified.script_id
            or script.version != verified.version
            or script.content_sha256 != verified.content_sha256
        ):
            return (
                None,
                (),
                (),
                "SCRIPT_INTEGRITY_TAMPERED",
                None,
                f"传入剧本对象与盘上核验快照不一致 ({script.script_id} v{script.version})",
                None,
            )

        if verified.status != "PUBLISHED":
            return (
                None,
                (),
                (),
                "SCRIPT_NOT_PUBLISHED",
                None,
                f"剧本 {verified.script_id!r} v{verified.version} 当前状态为 {verified.status!r}，仅允许回放 PUBLISHED 版本",
                None,
            )

        # 2) 三源 profile_id 强一致校验
        if verified.profile_id != profile_id:
            return (
                None,
                (),
                (),
                "PROFILE_MISMATCH",
                None,
                f"剧本 profile_id={verified.profile_id!r} 与当前任务 {profile_id!r} 不一致",
                None,
            )
        cred_summary = self._get_cred_summary(credential_id)
        if credential_id is not None:
            if cred_summary is None:
                return (
                    None,
                    (),
                    (),
                    "CREDENTIAL_BINDING_MISMATCH",
                    None,
                    f"绑定的凭证 {credential_id!r} 不存在于 Vault",
                    None,
                )
            if cred_summary.allowlist_profile_id != verified.profile_id:
                return (
                    None,
                    (),
                    (),
                    "PROFILE_MISMATCH",
                    None,
                    f"凭证绑定白名单 {cred_summary.allowlist_profile_id!r} 与剧本 {verified.profile_id!r} 不一致",
                    None,
                )
        allowed_vault_fields = set(cred_summary.field_names) if cred_summary is not None else set()

        # 3) 按剧本持久化列名确定性重算附件汇总
        parsed_atts: list[AttachmentSummary] = []
        for raw_p in attachment_paths:
            parsed_atts.append(
                self.attachment_parser.parse_file(
                    raw_p,
                    amount_columns=verified.amount_columns,
                    quantity_columns=verified.quantity_columns,
                )
            )
        att_tuple = tuple(parsed_atts)

        effective_params: dict[str, str] = {str(k): str(v) for k, v in script_params.items()}
        tabular_atts = [a for a in att_tuple if a.computed_total_yuan is not None]
        if len(tabular_atts) == 1:
            att0 = tabular_atts[0]
            assert att0.computed_total_yuan is not None
            effective_params["total_amount_yuan"] = f"{att0.computed_total_yuan:.2f}"
            if att0.row_count > 0:
                effective_params["item_count"] = str(att0.row_count)

        # 4) Step A：先检具名 {{vault.<cred_id>.<field>}} 越权或阶段/字段不一致 -> 优先报 CREDENTIAL_BINDING_MISMATCH
        for step in verified.steps:
            for cand in (step.action_value_template, step.option_label_template, step.file_path_template):
                m_named = _VAULT_ANY_RE.search(cand or "")
                if m_named is not None:
                    emb_cred, emb_field = m_named.group(1), m_named.group(2)
                    if (
                        step.action != "fill"
                        or (step.locator.expected_phase != "AUTH" and not verified.allow_business_vault_fields)
                        or not credential_id
                        or emb_cred != credential_id
                        or emb_field not in allowed_vault_fields
                    ):
                        return (
                            None,
                            (),
                            att_tuple,
                            "CREDENTIAL_BINDING_MISMATCH",
                            None,
                            f"步骤 {step.step_index} 具名 Vault 占位符与当前绑定凭证/阶段/字段不匹配 ({emb_cred}.{emb_field})",
                            None,
                        )

        # 5) 构造期望对账字段（绑定当次参数、动态日期宏与附件重算值）
        exp_by_key: dict[str, FieldExpectation] = {}
        missing_param_msg = ""
        for tpl_exp in verified.expected_field_templates:
            val_str = tpl_exp.expected_value_template
            m_p = _PARAM_SLOT_RE.match(val_str)
            if m_p is not None:
                pk = m_p.group(1)
                if pk in effective_params and effective_params[pk].strip():
                    val_str = effective_params[pk]
                else:
                    missing_param_msg = f"对账字段 {pk!r} 缺少当次参数值"
            val_str = resolve_dynamic_date_macros(val_str, now=now_local)
            exp_by_key[tpl_exp.field_key] = FieldExpectation(
                field_key=tpl_exp.field_key,
                label=tpl_exp.label,
                expected_value=val_str,
                kind=tpl_exp.kind,
            )
        for ext in extra_expected_fields:
            exp_by_key[ext.field_key] = ext
        # 若新附件得出确定性汇总值，强制兜底锚定防误填
        if len(tabular_atts) == 1:
            att0 = tabular_atts[0]
            assert att0.computed_total_yuan is not None
            amt_s = f"{att0.computed_total_yuan:.2f}"
            for k, ex in list(exp_by_key.items()):
                if ex.kind == "decimal" or k == "total_amount_yuan":
                    exp_by_key[k] = replace(ex, expected_value=amt_s, kind="decimal")
                elif k == "item_count" and att0.row_count > 0:
                    exp_by_key[k] = replace(ex, expected_value=str(att0.row_count), kind="int")
        resolved_expected = tuple(exp_by_key.values())
        amt_hint = self.orchestrator._infer_amount_hint(resolved_expected, att_tuple)

        # 6) 准备附件授权查找表（复用与 W06 _authorize_upload_path 等价校验）
        allowed_set, unique_names = self.orchestrator._build_allowed_attachment_lookup(attachment_paths)

        # 7) Step B：逐布三槽位物化 + 上传白名单校验
        planned_actions: list[BrowserAction] = []
        declared_param_keys = {p.field_key for p in verified.required_params}
        fallback_reason: ReplayFallbackReason | None = None
        fallback_msg = ""

        for step in verified.steps:
            if step.action not in REPLAYABLE_ACTIONS:
                fallback_reason = fallback_reason or "UNSUPPORTED_REPLAY_ACTION"
                fallback_msg = fallback_msg or f"步骤 {step.step_index} 动作 {step.action!r} 需移交大模型执行"
                continue

            mat_val = step.action_value_template
            mat_opt = step.option_label_template
            mat_file = step.file_path_template

            # Vault 逻辑槽物化
            m_vf = _VAULT_FIELD_RE.match(mat_val)
            if m_vf is not None:
                vf_name = m_vf.group(1)
                if (
                    step.action != "fill"
                    or (step.locator.expected_phase != "AUTH" and not verified.allow_business_vault_fields)
                    or not credential_id
                    or vf_name not in allowed_vault_fields
                ):
                    return (
                        None,
                        resolved_expected,
                        att_tuple,
                        "CREDENTIAL_BINDING_MISMATCH",
                        None,
                        f"步骤 {step.step_index} Vault 逻辑槽 {vf_name!r} 未绑定或超出允许阶段/凭证字段",
                        None,
                    )
                mat_val = f"{{{{vault.{credential_id}.{vf_name}}}}}"

            # 业务参数槽 {{param.<key>}} 物化
            for slot_attr_name, raw_tpl in (("value", mat_val), ("option_label", mat_opt)):
                m_p = _PARAM_SLOT_RE.match(raw_tpl)
                if m_p is not None:
                    pk = m_p.group(1)
                    if pk in declared_param_keys:
                        if pk in effective_params and effective_params[pk].strip():
                            if slot_attr_name == "value":
                                mat_val = effective_params[pk]
                            else:
                                mat_opt = effective_params[pk]
                        else:
                            if fallback_reason is None:
                                fallback_reason = "MISSING_REQUIRED_PARAM"
                                fallback_msg = f"步骤 {step.step_index} 缺少必需业务参数 {pk!r}"

            # 动态日期宏 {{date.*}} 按当前北京时间确定性解析
            mat_val = resolve_dynamic_date_macros(mat_val, now=now_local)
            mat_opt = resolve_dynamic_date_macros(mat_opt, now=now_local)

            # 附件槽 {{attachment.<idx>}} 物化 + 白名单路径授权
            if step.action == "upload_file":
                m_att = _ATT_SLOT_RE.match(mat_file)
                if m_att is not None:
                    idx_att = int(m_att.group(1))
                    if idx_att >= len(attachment_paths):
                        if fallback_reason is None:
                            fallback_reason = "MISSING_ATTACHMENT"
                            fallback_msg = f"步骤 {step.step_index} 缺少第 {idx_att} 份上传附件"
                    else:
                        candidate_p = str(attachment_paths[idx_att])
                        try:
                            mat_file = self.orchestrator._authorize_upload_path(
                                candidate_p, allowed_set, unique_names
                            )
                        except ValueError as exc:
                            return (
                                None,
                                resolved_expected,
                                att_tuple,
                                "UNAUTHORIZED_UPLOAD_PATH",
                                None,
                                str(exc),
                                None,
                            )
                elif mat_file and not _BRACE_RE.search(mat_file):
                    try:
                        mat_file = self.orchestrator._authorize_upload_path(
                            mat_file, allowed_set, unique_names
                        )
                    except ValueError as exc:
                        return (
                            None,
                            resolved_expected,
                            att_tuple,
                            "UNAUTHORIZED_UPLOAD_PATH",
                            None,
                            str(exc),
                            None,
                        )

            action_obj = BrowserAction(
                action=step.action,
                target_id=None,
                value=mat_val,
                option_label=mat_opt,
                file_path=mat_file,
                scroll_dx=step.scroll_dx,
                scroll_dy=step.scroll_dy,
                wait_timeout_ms=step.wait_timeout_ms,
                expected_fields=resolved_expected if step.recorded_action_level == "L3" else (),
                credential_id=credential_id,
                amount_yuan_hint=amt_hint,
                reason=f"replay:{verified.script_id}:v{verified.version}:step{step.step_index}",
            )

            # 8) Step C：对非缺失类动作执行严格未物化花括号预扫描（防止 blind_injector 静默填字面值）
            if fallback_reason is None:
                if self._scan_action_for_unresolved_placeholders(
                    action_obj,
                    phase=step.locator.expected_phase,
                    allow_business_vault=verified.allow_business_vault_fields,
                    bound_credential_id=credential_id,
                    allowed_field_names=allowed_vault_fields,
                ):
                    return (
                        None,
                        resolved_expected,
                        att_tuple,
                        "PLACEHOLDER_UNRESOLVED",
                        None,
                        f"步骤 {step.step_index} 检测到未物化或非法花括号占位符，已物理阻断执行",
                        None,
                    )

            planned_actions.append(action_obj)

        if fallback_reason is None and missing_param_msg:
            fallback_reason = "MISSING_REQUIRED_PARAM"
            fallback_msg = missing_param_msg

        if fallback_reason is not None:
            return planned_actions, resolved_expected, att_tuple, None, fallback_reason, fallback_msg, verified

        return planned_actions, resolved_expected, att_tuple, None, None, "", verified

    async def _emit_and_build_security_block(
        self,
        *,
        replay_state: HybridReplayState,
        block_reason: ReplayBlockReason,
        detail: str,
        on_event: TaskEventCallback | None,
        on_audit: TaskAuditCallback | None,
    ) -> HybridReplayState:
        await _emit_audit(
            on_audit,
            "replay_security_block",
            task_id=replay_state.run_state.task_id,
            script_id=replay_state.script_id,
            script_version=replay_state.script_version,
            reason=block_reason,
            detail=detail,
        )
        await _emit_event(
            on_event,
            "security_alert",
            task_id=replay_state.run_state.task_id,
            reason=block_reason,
            detail=detail,
        )
        blocked_run = replace(
            replay_state.run_state,
            status="TERMINATED_SECURITY",
            pending_takeover_packet=None,
            pending_l3_packet=None,
            security_reason=detail,
            error_message=detail,
        )
        return replace(
            replay_state,
            run_state=blocked_run,
            block_reason=block_reason,
        )

    async def start_replay(
        self,
        session: BrowserSession,
        script: DistilledScriptVersion,
        *,
        task_id: str,
        tenant_id: str,
        profile_id: str,
        start_url: str = "",
        instruction: str,
        credential_id: str | None = None,
        tier: TierMode = "balanced",
        attachment_paths: Sequence[str | Path] = (),
        script_params: Mapping[str, str] | None = None,
        extra_expected_fields: Sequence[FieldExpectation] = (),
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        now_local: datetime | None = None,
        on_event: TaskEventCallback | None = None,
        on_audit: TaskAuditCallback | None = None,
    ) -> HybridReplayState:
        self._require_authorization(credential_id, authorization)
        norm_paths = tuple(str(p) for p in attachment_paths)
        clean_params = {str(k): str(v) for k, v in (script_params or {}).items()}

        planned_actions, resolved_expected, att_tuple, block_reason, pre_fallback, pre_msg, verified_script = (
            self._prepare_and_validate_script(
                script,
                tenant_id=tenant_id,
                profile_id=profile_id,
                credential_id=credential_id,
                attachment_paths=norm_paths,
                script_params=clean_params,
                extra_expected_fields=extra_expected_fields,
                now_local=now_local,
            )
        )
        effective_script = verified_script or script

        init_run = AgentRunState(
            task_id=task_id,
            status="FAILED",
            tier=tier,
            instruction=instruction,
            credential_id=credential_id,
            attachment_paths=norm_paths,
            attachments=att_tuple,
            plan=None,
            expected_fields=resolved_expected,
            amount_columns=effective_script.amount_columns,
            quantity_columns=effective_script.quantity_columns,
        )

        r_state = HybridReplayState(
            run_state=init_run,
            tenant_id=tenant_id,
            profile_id=profile_id,
            script_id=effective_script.script_id,
            script_version=effective_script.version,
            next_step_index=0,
            script_params=clean_params,
            mode="REPLAYING",
        )

        if block_reason is not None:
            return await self._emit_and_build_security_block(
                replay_state=r_state,
                block_reason=block_reason,
                detail=pre_msg,
                on_event=on_event,
                on_audit=on_audit,
            )

        if start_url.strip() and session.current_url in ("", "about:blank"):
            await session.goto(start_url.strip())

        if pre_fallback is not None:
            return await self._fallback_to_orchestrator(
                session,
                r_state,
                script=effective_script,
                reason=pre_fallback,
                message=pre_msg,
                actor_role=actor_role,
                actor_id=actor_id,
                authorization=authorization,
                now=now,
                on_event=on_event,
                on_audit=on_audit,
            )

        assert planned_actions is not None
        return await self._execute_replay_steps(
            session,
            r_state,
            script=effective_script,
            planned_actions=planned_actions,
            actor_role=actor_role,
            actor_id=actor_id,
            authorization=authorization,
            now=now,
            on_event=on_event,
            on_audit=on_audit,
        )

    async def resume_after_takeover(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        *,
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        on_event: TaskEventCallback | None = None,
        on_audit: TaskAuditCallback | None = None,
    ) -> HybridReplayState:
        self._require_authorization(replay_state.run_state.credential_id, authorization)
        if replay_state.mode == "FALLBACK_HEALING":
            next_run = await self.orchestrator.resume_after_takeover(
                session,
                replay_state.run_state,
                actor_role=actor_role,
                actor_id=actor_id,
                authorization=authorization,
                now=now,
                on_event=on_event,
                on_audit=on_audit,
            )
            return await self._maybe_record_vnext_proposal(
                replace(replay_state, run_state=next_run),
                on_audit=on_audit,
            )

        run_state = replay_state.run_state
        if run_state.status != "WAITING_HUMAN_TAKEOVER" or run_state.pending_takeover_packet is None:
            raise ValueError(f"Replay state is not waiting for takeover (status={run_state.status!r})")

        try:
            loaded_script = self.script_store.load_version_verified(
                replay_state.tenant_id,
                replay_state.script_id,
                replay_state.script_version,
            )
        except (ScriptIntegrityTamperedError, KeyError) as exc:
            return await self._emit_and_build_security_block(
                replay_state=replay_state,
                block_reason="SCRIPT_INTEGRITY_TAMPERED",
                detail=str(exc),
                on_event=on_event,
                on_audit=on_audit,
            )

        planned_actions, _, _, block_reason, pre_fb, pre_msg, verified_script = self._prepare_and_validate_script(
            loaded_script,
            tenant_id=replay_state.tenant_id,
            profile_id=replay_state.profile_id,
            credential_id=run_state.credential_id,
            attachment_paths=run_state.attachment_paths,
            script_params=replay_state.script_params,
            extra_expected_fields=run_state.expected_fields,
        )
        if block_reason is not None:
            return await self._emit_and_build_security_block(
                replay_state=replay_state,
                block_reason=block_reason,
                detail=pre_msg or "接管恢复期剧本硬阻断",
                on_event=on_event,
                on_audit=on_audit,
            )

        await self.action_executor.resume_after_human_takeover(session, run_state.pending_takeover_packet)
        await _emit_audit(
            on_audit,
            "takeover_resumed",
            task_id=run_state.task_id,
            actor_id=actor_id,
            actor_role=actor_role,
            target_url=session.current_url,
            step_index=run_state.steps_used,
        )
        await _emit_event(
            on_event,
            "takeover_resumed",
            task_id=run_state.task_id,
            actor_id=actor_id,
        )

        effective_script = verified_script or loaded_script
        if pre_fb is not None or planned_actions is None:
            return await self._fallback_to_orchestrator(
                session,
                replace(
                    replay_state,
                    run_state=replace(run_state, pending_takeover_packet=None),
                ),
                script=effective_script,
                reason=pre_fb or "UNSUPPORTED_REPLAY_ACTION",
                message=pre_msg or "接管恢复期剧本参数或条件需移交大模型续跑",
                actor_role=actor_role,
                actor_id=actor_id,
                authorization=authorization,
                now=now,
                on_event=on_event,
                on_audit=on_audit,
            )

        # 若接管验证期间目标系统尚未自动跳转，继续复用当前 index 重新点击登录提交；若已跳转后续页则步进 +1
        cur_idx = replay_state.next_step_index
        if cur_idx < len(effective_script.steps):
            step_cur = effective_script.steps[cur_idx]
            exp_after = step_cur.assertion.expected_url_path_prefix
            cur_path = _url_path(session.current_url)
            if exp_after and exp_after != step_cur.locator.url_path_prefix and cur_path == exp_after:
                cur_idx += 1

        resumed_state = replace(
            replay_state,
            run_state=replace(run_state, pending_takeover_packet=None),
            next_step_index=cur_idx,
        )
        return await self._execute_replay_steps(
            session,
            resumed_state,
            script=effective_script,
            planned_actions=planned_actions,
            actor_role=actor_role,
            actor_id=actor_id,
            authorization=authorization,
            now=now,
            on_event=on_event,
            on_audit=on_audit,
        )

    async def execute_l3_decision_phase(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        *,
        signature: ApprovalSignature,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        on_event: TaskEventCallback | None = None,
        on_audit: TaskAuditCallback | None = None,
    ) -> ReplayL3DecisionPhaseOutcome:
        """混合回放 L3 审批 Phase A：验证剧本完整性与签章并执行点击/驳回，返回是否需 Phase B 续跑。"""
        self._require_authorization(replay_state.run_state.credential_id, authorization)
        if replay_state.mode == "FALLBACK_HEALING":
            phase_a = await self.orchestrator.execute_l3_decision_phase(
                session,
                replay_state.run_state,
                signature,
                authorization=authorization,
                now=now,
                on_event=on_event,
                on_audit=on_audit,
            )
            updated_rs = replace(replay_state, run_state=phase_a.state)
            if not phase_a.needs_continuation:
                updated_rs = await self._maybe_record_vnext_proposal(updated_rs, on_audit=on_audit)
            return ReplayL3DecisionPhaseOutcome(
                replay_state=updated_rs,
                needs_continuation=phase_a.needs_continuation,
                initial_heal=phase_a.initial_heal,
            )

        run_state = replay_state.run_state
        if run_state.status != "PENDING_HUMAN_APPROVAL" or run_state.pending_l3_packet is None:
            raise ValueError(f"Replay state is not pending L3 approval (status={run_state.status!r})")

        try:
            verified = self.script_store.load_version_verified(
                replay_state.tenant_id,
                replay_state.script_id,
                replay_state.script_version,
            )
        except (ScriptIntegrityTamperedError, KeyError) as exc:
            blocked = await self._emit_and_build_security_block(
                replay_state=replay_state,
                block_reason="SCRIPT_INTEGRITY_TAMPERED",
                detail=str(exc),
                on_event=on_event,
                on_audit=on_audit,
            )
            return ReplayL3DecisionPhaseOutcome(replay_state=blocked, needs_continuation=False)

        if verified.status != "PUBLISHED":
            blocked = await self._emit_and_build_security_block(
                replay_state=replay_state,
                block_reason="SCRIPT_NOT_PUBLISHED",
                detail=f"L3 放行前核验剧本 {verified.script_id!r} v{verified.version} 状态已变为 {verified.status!r}，拒绝执行 L3 动作",
                on_event=on_event,
                on_audit=on_audit,
            )
            return ReplayL3DecisionPhaseOutcome(replay_state=blocked, needs_continuation=False)

        packet = run_state.pending_l3_packet
        tier_spec = self.orchestrator.tier_policy_store.get_spec(run_state.tier)
        breaker = TierCircuitBreaker(tier_spec, initial_state=run_state)
        inc_off, max_nodes = self.orchestrator._extract_prefs()
        resume_fn = self.action_executor.resume_l3_approved
        resume_extra = self.orchestrator._filter_supported_kwargs(
            resume_fn,
            {"include_offscreen": inc_off, "max_nodes": max_nodes},
        )
        res = await resume_fn(
            session,
            packet,
            signature,
            authorization=authorization,
            now=now,
            **resume_extra,
        )
        await _emit_event(
            on_event,
            "l3_approval_resolved",
            task_id=run_state.task_id,
            approval_id=signature.approval_id,
            decision=signature.decision,
            approver_id=signature.approver_id,
        )

        if res.status == "REJECTED":
            breaker.record_heal_or_progress(progressed=False, heal_triggered=True)
            hf = HealFeedback(
                round_no=breaker.consecutive_heals,
                error_source="APPROVAL_REJECTED",
                message=f"L3 高危动作被审批官 ({signature.approver_id}) 驳回，请修正后重试: {res.error_message}",
                page_url=res.url_after,
                dom_hash=res.dom_hash_after,
            )
            rej_rec = StepTraceRecord(
                step_index=breaker.steps_used + 1,
                phase=res.phase_after,
                decision="L3_REJECTED",
                action=res.action,
                target_id=packet.pending_action.target_id,
                execution_status="REJECTED",
                action_level="L3",
                url_before=res.url_before,
                url_after=res.url_after,
                dom_hash_before=res.dom_hash_before,
                dom_hash_after=res.dom_hash_after,
                used_vision=False,
                prompt_tokens=0,
                vision_tokens=0,
                completion_tokens=0,
                cost_rmb=_ZERO,
                heal_feedback=hf,
                note=res.error_message,
                execution_mode="REPLAY_0TOKEN",
            )
            rej_run = replace(
                self.orchestrator._sync_breaker_to_state(run_state, breaker, status="PENDING_HUMAN_APPROVAL"),
                pending_l3_packet=None,
                heal_history=(*run_state.heal_history, hf),
                trace=(*run_state.trace, rej_rec),
            )
            await _emit_audit(
                on_audit,
                "step_trace",
                task_id=run_state.task_id,
                script_id=replay_state.script_id,
                script_version=replay_state.script_version,
                step_index=rej_rec.step_index,
                phase=rej_rec.phase,
                decision=rej_rec.decision,
                action=rej_rec.action,
                target_id=rej_rec.target_id,
                execution_status=rej_rec.execution_status,
                action_level=rej_rec.action_level,
                url_before=rej_rec.url_before,
                url_after=rej_rec.url_after,
                dom_hash_before=rej_rec.dom_hash_before,
                dom_hash_after=rej_rec.dom_hash_after,
                used_vision=False,
                vision_route_source="NONE",
                prompt_tokens=0,
                vision_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                cost_rmb=str(rej_rec.cost_rmb),
                execution_mode="REPLAY_0TOKEN",
                note=rej_rec.note,
            )
            await _emit_event(
                on_event,
                "heal_feedback",
                task_id=run_state.task_id,
                round_no=hf.round_no,
                error_source=hf.error_source,
                message=hf.message,
            )
            return ReplayL3DecisionPhaseOutcome(
                replay_state=replace(replay_state, run_state=rej_run, mode="FALLBACK_HEALING"),
                needs_continuation=True,
                initial_heal=hf,
            )

        prev_l3 = (
            run_state.trace[-1]
            if run_state.trace and run_state.trace[-1].execution_status == "PENDING_HUMAN_APPROVAL"
            else None
        )
        approved_trace = StepTraceRecord(
            step_index=breaker.steps_used + 1,
            phase=res.phase_after,
            decision="L3_APPROVED",
            action=res.action,
            target_id=packet.pending_action.target_id,
            execution_status=res.status,
            action_level="L3",
            url_before=res.url_before,
            url_after=res.url_after,
            dom_hash_before=res.dom_hash_before,
            dom_hash_after=res.dom_hash_after,
            used_vision=False,
            prompt_tokens=0,
            vision_tokens=0,
            completion_tokens=0,
            cost_rmb=_ZERO,
            note=f"approver={signature.approver_id} receipt={res.receipt_summary.get('receipt_no', '')}",
            target_role=prev_l3.target_role if prev_l3 and prev_l3.target_role else "button",
            target_name=(prev_l3.target_name if prev_l3 else "") or packet.gate_decision.target_label,
            target_testid=prev_l3.target_testid if prev_l3 else "",
            execution_mode="REPLAY_0TOKEN",
        )
        next_run = replace(
            run_state,
            pending_l3_packet=None,
            recent_dom_hashes=(*run_state.recent_dom_hashes, res.dom_hash_after)[-6:],
            recent_urls=(*run_state.recent_urls, res.url_after)[-6:],
            trace=(*run_state.trace, approved_trace),
        )
        step_payload = {
            "task_id": run_state.task_id,
            "script_id": replay_state.script_id,
            "script_version": replay_state.script_version,
            "step_index": approved_trace.step_index,
            "phase": approved_trace.phase,
            "decision": approved_trace.decision,
            "action": approved_trace.action,
            "target_id": approved_trace.target_id,
            "execution_status": approved_trace.execution_status,
            "action_level": approved_trace.action_level,
            "url_before": approved_trace.url_before,
            "url_after": approved_trace.url_after,
            "dom_hash_before": approved_trace.dom_hash_before,
            "dom_hash_after": approved_trace.dom_hash_after,
            "used_vision": False,
            "vision_route_source": "NONE",
            "prompt_tokens": 0,
            "vision_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "cost_rmb": str(approved_trace.cost_rmb),
            "execution_mode": "REPLAY_0TOKEN",
            "note": approved_trace.note,
        }
        if res.status in ("BLOCKED_ALLOWLIST", "HIGH_RISK_VIOLATION", "FAILED"):
            failed_run = self.orchestrator._sync_breaker_to_state(
                next_run,
                breaker,
                status="FAILED",
                error_message=res.error_message or f"L3 放行后执行失败 ({res.status})",
            )
            await _emit_audit(on_audit, "step_trace", **step_payload)
            await _emit_event(on_event, "step_trace", **step_payload)
            if res.status in ("BLOCKED_ALLOWLIST", "HIGH_RISK_VIOLATION"):
                await _emit_audit(
                    on_audit,
                    "security_alert",
                    task_id=run_state.task_id,
                    reason=res.status,
                    detail=failed_run.error_message,
                )
                await _emit_event(
                    on_event,
                    "security_alert",
                    task_id=run_state.task_id,
                    reason=res.status,
                    detail=failed_run.error_message,
                )
            await _emit_event(
                on_event,
                "task_failed",
                task_id=run_state.task_id,
                reason=res.status,
                error_message=failed_run.error_message,
            )
            return ReplayL3DecisionPhaseOutcome(
                replay_state=replace(replay_state, run_state=failed_run),
                needs_continuation=False,
                initial_heal=None,
            )

        out_run = self.orchestrator._sync_breaker_to_state(
            next_run,
            breaker,
            status="COMPLETED",
            receipt_summary=res.receipt_summary,
        )
        await _emit_audit(on_audit, "step_trace", **step_payload)
        await _emit_event(on_event, "step_trace", **step_payload)
        await _emit_event(
            on_event,
            "task_completed",
            task_id=run_state.task_id,
            receipt_summary=dict(out_run.receipt_summary),
            total_cost_rmb=str(out_run.total_cost_rmb),
            model_source=out_run.model_source,
            tenant_cost_rmb=(
                f"{out_run.tenant_cost_rmb:.4f}"
                if out_run.tenant_cost_rmb is not None
                else None
            ),
            tenant_cost_status=out_run.tenant_cost_status,
        )
        return ReplayL3DecisionPhaseOutcome(
            replay_state=replace(replay_state, run_state=out_run),
            needs_continuation=False,
            initial_heal=None,
        )

    async def continue_after_l3_phase(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        *,
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        initial_heal: HealFeedback | None = None,
        on_event: TaskEventCallback | None = None,
        on_audit: TaskAuditCallback | None = None,
    ) -> HybridReplayState:
        """混合回放 L3 审批 Phase B：执行大模型重规划/续跑并在完成后落盘 vNext 修复提案。"""
        self._require_authorization(replay_state.run_state.credential_id, authorization)
        next_run = await self.orchestrator.continue_after_l3_phase(
            session,
            replay_state.run_state,
            actor_role=actor_role,
            actor_id=actor_id,
            authorization=authorization,
            now=now,
            initial_heal=initial_heal,
            on_event=on_event,
            on_audit=on_audit,
        )
        return await self._maybe_record_vnext_proposal(
            replace(replay_state, run_state=next_run),
            on_audit=on_audit,
        )

    async def resume_after_l3_decision(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        *,
        signature: ApprovalSignature,
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        on_event: TaskEventCallback | None = None,
        on_audit: TaskAuditCallback | None = None,
    ) -> HybridReplayState:
        phase_a = await self.execute_l3_decision_phase(
            session,
            replay_state,
            signature=signature,
            authorization=authorization,
            now=now,
            on_event=on_event,
            on_audit=on_audit,
        )
        if not phase_a.needs_continuation:
            return phase_a.replay_state
        return await self.continue_after_l3_phase(
            session,
            phase_a.replay_state,
            actor_role=actor_role,
            actor_id=actor_id,
            authorization=authorization,
            now=now,
            initial_heal=phase_a.initial_heal,
            on_event=on_event,
            on_audit=on_audit,
        )

    async def resume_after_clarification(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        answers: str | Mapping[str, str],
        *,
        extra_attachments: Sequence[Path | str] = (),
        preparsed_extra_attachments: tuple[Sequence[str], Sequence[Any]] | None = None,
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        on_event: TaskEventCallback | None = None,
        on_audit: TaskAuditCallback | None = None,
    ) -> HybridReplayState:
        self._require_authorization(replay_state.run_state.credential_id, authorization)
        next_run = await self.orchestrator.resume_after_clarification(
            session,
            replay_state.run_state,
            answers,
            extra_attachments=extra_attachments,
            preparsed_extra_attachments=preparsed_extra_attachments,
            actor_role=actor_role,
            actor_id=actor_id,
            authorization=authorization,
            now=now,
            on_event=on_event,
            on_audit=on_audit,
        )
        updated = replace(replay_state, run_state=next_run, mode="FALLBACK_HEALING")
        return await self._maybe_record_vnext_proposal(updated, on_audit=on_audit)

    async def _execute_replay_steps(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        *,
        script: DistilledScriptVersion,
        planned_actions: Sequence[BrowserAction],
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        on_event: TaskEventCallback | None,
        on_audit: TaskAuditCallback | None,
    ) -> HybridReplayState:
        run_state = replay_state.run_state
        tier_spec = self.orchestrator.tier_policy_store.get_spec(run_state.tier)
        breaker = TierCircuitBreaker(tier_spec, initial_state=run_state)
        cred_summary = self._get_cred_summary(run_state.credential_id)
        allowed_fields = set(cred_summary.field_names) if cred_summary is not None else set()

        idx = replay_state.next_step_index
        hits = replay_state.replay_steps_hit

        while idx < len(script.steps):
            step = script.steps[idx]
            snap = await self.action_executor.axtree_extractor.extract(session.page)
            phase_now = self.action_executor.get_session_phase(session.session_id)

            matched_node: AXNode | None = None
            if step.action not in ("scroll", "wait_network_idle"):
                matched_node, mismatch_reason = _match_semantic_node(snap, step.locator)
                if mismatch_reason is not None or matched_node is None:
                    return await self._fallback_to_orchestrator(
                        session,
                        replace(
                            replay_state,
                            run_state=self.orchestrator._sync_breaker_to_state(run_state, breaker, status="FAILED"),
                            next_step_index=idx,
                            replay_steps_hit=hits,
                        ),
                        script=script,
                        reason=mismatch_reason or "NODE_NOT_FOUND",
                        message=f"步骤 {step.step_index} 确定性语义定位失败 ({mismatch_reason}): role={step.locator.role}, name={step.locator.accessible_name}",
                        actor_role=actor_role,
                        actor_id=actor_id,
                        authorization=authorization,
                        now=now,
                        on_event=on_event,
                        on_audit=on_audit,
                    )

            browser_action = replace(
                planned_actions[idx],
                target_id=matched_node.element_id if matched_node is not None else None,
            )

            # 每步调用执行器前再次独立执行出口占位符扫描
            if self._scan_action_for_unresolved_placeholders(
                browser_action,
                phase=phase_now,
                allow_business_vault=script.allow_business_vault_fields,
                bound_credential_id=run_state.credential_id,
                allowed_field_names=allowed_fields,
            ):
                msg = f"步骤 {step.step_index} 出口扫描发现非法或未物化占位符，已物理拦截"
                await _emit_audit(
                    on_audit,
                    "replay_security_block",
                    task_id=run_state.task_id,
                    script_id=script.script_id,
                    script_version=script.version,
                    reason="PLACEHOLDER_UNRESOLVED",
                    detail=msg,
                )
                await _emit_event(
                    on_event,
                    "security_alert",
                    task_id=run_state.task_id,
                    reason="PLACEHOLDER_UNRESOLVED",
                    detail=msg,
                )
                blocked_run = replace(
                    self.orchestrator._sync_breaker_to_state(run_state, breaker, status="TERMINATED_SECURITY"),
                    security_reason=msg,
                    error_message=msg,
                )
                return replace(
                    replay_state,
                    run_state=blocked_run,
                    next_step_index=idx,
                    block_reason="PLACEHOLDER_UNRESOLVED",
                    replay_steps_hit=hits,
                )

            breaker.increment_step()
            exec_res: ExecutionResult = await self.action_executor.execute_action(
                session,
                browser_action,
                actor_role=actor_role,
                actor_id=actor_id,
                task_id=run_state.task_id,
                snapshot_before=snap,
                authorization=authorization,
                now=now,
            )

            base_trace = StepTraceRecord(
                step_index=breaker.steps_used,
                phase=exec_res.phase_after,
                decision="ACT",
                action=browser_action.action,
                target_id=browser_action.target_id,
                execution_status=exec_res.status,
                action_level=exec_res.action_level,
                url_before=exec_res.url_before,
                url_after=exec_res.url_after,
                dom_hash_before=exec_res.dom_hash_before,
                dom_hash_after=exec_res.dom_hash_after,
                used_vision=False,
                prompt_tokens=0,
                vision_tokens=0,
                completion_tokens=0,
                cost_rmb=_ZERO,
                note=f"0-Token 回放 step {step.step_index}",
                target_role=step.locator.role,
                target_name=step.locator.accessible_name,
                target_testid=step.locator.testid,
                action_value_template=step.action_value_template,
                option_label_template=step.option_label_template,
                file_path_template=step.file_path_template,
                matched_field_key=step.matched_field_key,
                scroll_dx=step.scroll_dx,
                scroll_dy=step.scroll_dy,
                wait_timeout_ms=step.wait_timeout_ms,
                execution_mode="REPLAY_0TOKEN",
            )

            async def _broadcast(rec: StepTraceRecord) -> None:
                p = {
                    "task_id": run_state.task_id,
                    "script_id": script.script_id,
                    "script_version": script.version,
                    "step_index": rec.step_index,
                    "phase": rec.phase,
                    "decision": rec.decision,
                    "action": rec.action,
                    "target_id": rec.target_id,
                    "execution_status": rec.execution_status,
                    "action_level": rec.action_level,
                    "url_before": rec.url_before,
                    "url_after": rec.url_after,
                    "dom_hash_before": rec.dom_hash_before,
                    "dom_hash_after": rec.dom_hash_after,
                    "used_vision": False,
                    "cost_rmb": str(rec.cost_rmb),
                    "execution_mode": "REPLAY_0TOKEN",
                    "note": rec.note,
                }
                await _emit_audit(on_audit, "step_trace", **p)
                await _emit_event(on_event, "step_trace", **p)

            if exec_res.status in ("BLOCKED_ALLOWLIST", "HIGH_RISK_VIOLATION"):
                run_state = replace(run_state, trace=(*run_state.trace, base_trace))
                await _broadcast(base_trace)
                sec_run = self.orchestrator._sync_breaker_to_state(
                    run_state,
                    breaker,
                    status="TERMINATED_SECURITY",
                    security_reason=exec_res.error_message,
                    error_message=exec_res.error_message,
                )
                return replace(replay_state, run_state=sec_run, next_step_index=idx, replay_steps_hit=hits)

            if exec_res.status == "WAITING_HUMAN_TAKEOVER":
                run_state = replace(run_state, trace=(*run_state.trace, base_trace))
                await _broadcast(base_trace)
                tk_run = self.orchestrator._sync_breaker_to_state(
                    run_state,
                    breaker,
                    status="WAITING_HUMAN_TAKEOVER",
                    pending_takeover_packet=exec_res.takeover_packet,
                    error_message=exec_res.error_message,
                )
                await _emit_event(
                    on_event,
                    "takeover_required",
                    task_id=run_state.task_id,
                    takeover_id=exec_res.takeover_packet.takeover_id if exec_res.takeover_packet else "",
                    page_url=exec_res.url_after,
                    reason=exec_res.error_message,
                )
                return replace(replay_state, run_state=tk_run, next_step_index=idx, replay_steps_hit=hits)

            if exec_res.status == "PENDING_HUMAN_APPROVAL":
                l3_res = exec_res
                if run_state.expected_fields and (
                    l3_res.l3_packet is None or not l3_res.l3_packet.reconciliation.comparisons
                ):
                    amt_hint = self.orchestrator._infer_amount_hint(run_state.expected_fields, run_state.attachments)
                    enriched = replace(
                        browser_action,
                        expected_fields=run_state.expected_fields,
                        amount_yuan_hint=amt_hint,
                    )
                    l3_res = await self.action_executor.execute_action(
                        session,
                        enriched,
                        actor_role=actor_role,
                        actor_id=actor_id,
                        task_id=run_state.task_id,
                        snapshot_before=snap,
                        authorization=authorization,
                        now=now,
                    )
                l3_pkt = l3_res.l3_packet
                if l3_pkt is not None and not l3_pkt.reconciliation.all_matched:
                    mismatch_details = "；".join(
                        f"{c.label}(期望={c.expected_value}, 页面={c.actual_value})"
                        for c in l3_pkt.reconciliation.comparisons
                        if not c.matched
                    )
                    dec_rec = replace(base_trace, execution_status="DECIMAL_MISMATCH", action_level="L3", note=mismatch_details)
                    run_state = replace(run_state, trace=(*run_state.trace, dec_rec))
                    await _broadcast(dec_rec)
                    return await self._fallback_to_orchestrator(
                        session,
                        replace(
                            replay_state,
                            run_state=self.orchestrator._sync_breaker_to_state(run_state, breaker, status="FAILED"),
                            next_step_index=idx,
                            replay_steps_hit=hits,
                        ),
                        script=script,
                        reason="DECIMAL_MISMATCH",
                        message=f"L3 提交前 Decimal 回读不一致: {mismatch_details}",
                        actor_role=actor_role,
                        actor_id=actor_id,
                        authorization=authorization,
                        now=now,
                        on_event=on_event,
                        on_audit=on_audit,
                    )

                l3_rec = replace(base_trace, execution_status="PENDING_HUMAN_APPROVAL", action_level="L3", note=l3_res.error_message)
                run_state = replace(run_state, trace=(*run_state.trace, l3_rec))
                await _broadcast(l3_rec)
                l3_run = self.orchestrator._sync_breaker_to_state(
                    run_state,
                    breaker,
                    status="PENDING_HUMAN_APPROVAL",
                    pending_l3_packet=l3_pkt,
                    error_message=l3_res.error_message,
                )
                await _emit_event(
                    on_event,
                    "l3_approval_required",
                    task_id=run_state.task_id,
                    approval_id=l3_pkt.challenge.approval_id if l3_pkt else "",
                    page_url=l3_res.url_after,
                    target_label=l3_pkt.gate_decision.target_label if l3_pkt else "",
                )
                return replace(replay_state, run_state=l3_run, next_step_index=idx + 1, replay_steps_hit=hits)

            if exec_res.status == "FAILED" or exec_res.page_alerts:
                fail_reason: ReplayFallbackReason = "ASSERTION_FAILED"
                fail_rec = replace(base_trace, execution_status=exec_res.status, note=exec_res.error_message or "页面红字或动作失败")
                run_state = replace(run_state, trace=(*run_state.trace, fail_rec))
                await _broadcast(fail_rec)
                return await self._fallback_to_orchestrator(
                    session,
                    replace(
                        replay_state,
                        run_state=self.orchestrator._sync_breaker_to_state(run_state, breaker, status="FAILED"),
                        next_step_index=idx,
                        replay_steps_hit=hits,
                    ),
                    script=script,
                    reason=fail_reason,
                    message=exec_res.error_message or f"页面校验提示: {' | '.join(exec_res.page_alerts)}",
                    actor_role=actor_role,
                    actor_id=actor_id,
                    authorization=authorization,
                    now=now,
                    on_event=on_event,
                    on_audit=on_audit,
                )

            # 步后确定性断言（url_path_after 与 Decimal 精度一致检查）
            post_fail_reason, post_fail_msg = self._check_post_step_assertion(
                step=step,
                exec_res=exec_res,
                effective_params=replay_state.script_params,
                run_state=run_state,
                browser_action=browser_action,
            )
            run_state = replace(
                run_state,
                recent_dom_hashes=(*run_state.recent_dom_hashes, exec_res.dom_hash_after)[-6:],
                recent_urls=(*run_state.recent_urls, exec_res.url_after)[-6:],
                trace=(*run_state.trace, base_trace),
            )
            await _broadcast(base_trace)

            if post_fail_reason is not None:
                return await self._fallback_to_orchestrator(
                    session,
                    replace(
                        replay_state,
                        run_state=self.orchestrator._sync_breaker_to_state(run_state, breaker, status="FAILED"),
                        next_step_index=idx,
                        replay_steps_hit=hits,
                    ),
                    script=script,
                    reason=post_fail_reason,
                    message=post_fail_msg,
                    actor_role=actor_role,
                    actor_id=actor_id,
                    authorization=authorization,
                    now=now,
                    on_event=on_event,
                    on_audit=on_audit,
                )

            hits += 1
            if exec_res.receipt_summary.get("receipt_no"):
                done_run = self.orchestrator._sync_breaker_to_state(
                    run_state,
                    breaker,
                    status="COMPLETED",
                    receipt_summary=exec_res.receipt_summary,
                )
                return replace(replay_state, run_state=done_run, next_step_index=idx + 1, replay_steps_hit=hits)

            idx += 1

        done_run = self.orchestrator._sync_breaker_to_state(run_state, breaker, status="COMPLETED")
        return replace(replay_state, run_state=done_run, next_step_index=idx, replay_steps_hit=hits)

    @staticmethod
    def _check_post_step_assertion(
        *,
        step: DistilledStep,
        exec_res: ExecutionResult,
        effective_params: Mapping[str, str],
        run_state: AgentRunState,
        browser_action: BrowserAction,
    ) -> tuple[ReplayFallbackReason | None, str]:
        exp_path = step.assertion.expected_url_path_prefix
        if exp_path:
            actual_path = _url_path(exec_res.url_after)
            if not actual_path.startswith(exp_path):
                return (
                    "ASSERTION_FAILED",
                    f"步骤 {step.step_index} 步后路径断言失败：期望前缀 {exp_path!r}，实际 {actual_path!r}",
                )

        dec_key = step.assertion.expected_decimal_param
        if dec_key and browser_action.action == "fill":
            exp_obj = next((f for f in run_state.expected_fields if f.field_key == dec_key), None)
            expected_str = exp_obj.expected_value if exp_obj else effective_params.get(dec_key, "")
            if expected_str:
                try:
                    d_exp = Decimal(expected_str).quantize(_CENT, rounding=ROUND_HALF_UP)
                    d_act = Decimal(browser_action.value).quantize(_CENT, rounding=ROUND_HALF_UP)
                    if d_exp != d_act:
                        return (
                            "DECIMAL_MISMATCH",
                            f"步骤 {step.step_index} Decimal 数值断言失败：期望 {d_exp:.2f}，填入 {d_act:.2f}",
                        )
                except Exception:
                    return (
                        "DECIMAL_MISMATCH",
                        f"步骤 {step.step_index} Decimal 解析失败：{browser_action.value!r}",
                    )
        return None, ""

    async def _fallback_to_orchestrator(
        self,
        session: BrowserSession,
        replay_state: HybridReplayState,
        *,
        script: DistilledScriptVersion,
        reason: ReplayFallbackReason,
        message: str,
        actor_role: str,
        actor_id: str,
        authorization: AuthorizationSpec | None,
        now: datetime | None,
        on_event: TaskEventCallback | None,
        on_audit: TaskAuditCallback | None,
    ) -> HybridReplayState:
        await _emit_audit(
            on_audit,
            "replay_mismatch_fallback",
            task_id=replay_state.run_state.task_id,
            script_id=script.script_id,
            script_version=script.version,
            step_index=replay_state.next_step_index + 1,
            mismatch_reason=reason,
            detail=message,
        )
        await _emit_event(
            on_event,
            "heal_feedback",
            task_id=replay_state.run_state.task_id,
            round_no=1,
            error_source="PLAN_VALIDATION" if reason in ("MISSING_REQUIRED_PARAM", "MISSING_ATTACHMENT") else "ACTION_FAILED",
            message=f"0-Token 回放触发确定性失配 ({reason})，已原地切换大模型自愈：{message}",
        )
        hf = HealFeedback(
            round_no=len(replay_state.run_state.heal_history) + 1,
            error_source="ACTION_FAILED",
            message=f"回放失配 ({reason})：{message}",
            page_url=session.current_url,
            dom_hash="",
        )
        healed_run = await self.orchestrator.continue_from_state(
            session,
            replace(replay_state.run_state, heal_history=(*replay_state.run_state.heal_history, hf)),
            actor_role=actor_role,
            actor_id=actor_id,
            authorization=authorization,
            now=now,
            initial_heal=hf,
            on_event=on_event,
            on_audit=on_audit,
        )
        next_rs = replace(
            replay_state,
            run_state=healed_run,
            mode="FALLBACK_HEALING",
            fallback_reason=reason,
        )
        return await self._maybe_record_vnext_proposal(next_rs, on_audit=on_audit)

    async def _maybe_record_vnext_proposal(
        self,
        replay_state: HybridReplayState,
        *,
        on_audit: TaskAuditCallback | None,
    ) -> HybridReplayState:
        if replay_state.mode != "FALLBACK_HEALING" or replay_state.run_state.status != "COMPLETED":
            return replay_state

        try:
            parent_script = self.script_store.load_version_verified(
                replay_state.tenant_id,
                replay_state.script_id,
                replay_state.script_version,
            )
        except Exception:
            parent_script = None

        forbidden = self.orchestrator._collect_forbidden_secrets(replay_state.run_state.credential_id)
        from core.trajectory_distiller import TrajectoryDistiller

        distiller = TrajectoryDistiller()
        candidate = distiller.distill_from_run_state(
            replay_state.run_state,
            tenant_id=replay_state.tenant_id,
            profile_id=replay_state.profile_id,
            script_id=replay_state.script_id,
            name=parent_script.name if parent_script else replay_state.script_id,
            parent_version=parent_script,
            origin_script_id=replay_state.script_id,
            allow_business_vault_fields=parent_script.allow_business_vault_fields if parent_script else False,
            forbidden_secrets=forbidden,
            target_status="PROPOSAL_PENDING",
        )
        saved_prop, superseded_old, _incremented = self.script_store.save_or_deduplicate_proposal(candidate)
        if superseded_old is not None:
            await _emit_audit(
                on_audit,
                "script_proposal_rejected",
                task_id=f"script-gov:{saved_prop.script_id}",
                script_id=saved_prop.script_id,
                script_version=superseded_old.version,
                reason="SUPERSEDED_BY_NEWER_PROPOSAL",
                superseded_by_version=saved_prop.version,
                rejected_by="system",
                comment="自愈生成更新版本 vNext 提案，替换同源待批提案",
            )
        await _emit_audit(
            on_audit,
            "script_proposal_created",
            task_id=f"script-gov:{saved_prop.script_id}",
            script_id=saved_prop.script_id,
            script_version=saved_prop.version,
            parent_version=saved_prop.parent_version,
            occurrence_count=saved_prop.occurrence_count,
            source_task_id=replay_state.run_state.task_id,
            diff_count=len(saved_prop.diff_summary.items),
            content_sha256=saved_prop.content_sha256,
        )
        return replace(replay_state, generated_proposal_version=saved_prop.version)
