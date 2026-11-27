# -*- coding: utf-8 -*-
"""W10 · 轨迹蒸馏编译器：零 XPath、零明文泄露、三槽位归一化与确定性版本 Diff。"""
from __future__ import annotations

from datetime import UTC, datetime
import re
from typing import Sequence
from urllib.parse import urlparse

from core.blind_injector import BlindCredentialInjector
from core.executor_models import FieldExpectation
from core.planner_models import AgentRunState, StepTraceRecord
from core.privacy_sanitizer import sanitize_text
from core.script_models import (
    REPLAYABLE_ACTIONS,
    DistilledScriptVersion,
    DistilledStep,
    ExpectedFieldTemplate,
    RequiredParamSpec,
    ScriptDiffItem,
    ScriptDiffSummary,
    ScriptVersionStatus,
    SemanticLocator,
    StepAssertion,
    TaskSourceTraceRecord,
    compute_script_content_sha256,
)

_XPATH_OR_INDEX_RE = re.compile(r"(?:^xpath=|//|\[@\w+=|:nth-child\(|:nth-of-type\()", re.IGNORECASE)
_BRACE_RE = re.compile(r"\{\{|\}\}")
_ATT_SLOT_RE = re.compile(r"^\{\{attachment\.(\d+)\}\}$")
_VAULT_FIELD_SLOT_RE = re.compile(r"^\{\{vault_field\.([A-Za-z0-9_\-]+)\}\}$")
_PARAM_SLOT_RE = re.compile(r"^\{\{param\.([A-Za-z0-9_\-]+)\}\}$")


class DistillationError(ValueError):
    """轨迹蒸馏违反确定性或安全约束时抛出的结构化错误。"""

    def __init__(self, message: str, *, error_code: str = "INVALID_SOURCE_TASK") -> None:
        super().__init__(message)
        self.error_code = error_code


def _extract_url_path(url: str) -> str:
    clean = (url or "").strip()
    if not clean:
        return ""
    parsed = urlparse(clean)
    return parsed.path or "/"


def _ensure_safe_text(
    raw: str,
    *,
    forbidden_secrets: Sequence[str],
    allow_braces: bool = False,
) -> str:
    if raw and _XPATH_OR_INDEX_RE.search(raw):
        raise DistillationError(
            f"禁止将脆硬 XPath 或索引选择器写入剧本: {raw!r}",
            error_code="UNSUPPORTED_ACTION_IN_TRACE",
        )
    if not allow_braces and raw and _BRACE_RE.search(raw):
        raise DistillationError(
            f"剧本文本出现非法未受控花括号模板: {raw!r}",
            error_code="SECRET_LEAK_DETECTED",
        )
    sanitized, stats = sanitize_text(raw, forbidden_secrets=forbidden_secrets)
    if stats.get("forbidden_secrets", 0) > 0:
        raise DistillationError(
            "蒸馏过程检测到敏感凭证明文企图进入剧本，已物理阻断",
            error_code="SECRET_LEAK_DETECTED",
        )
    if any(stats.get(k, 0) > 0 for k in ("password_field", "id_card", "bank_card", "phone")):
        raise DistillationError(
            "蒸馏过程检测到个人敏感信息/口令泄露风险，请先完成占位符脱敏",
            error_code="SECRET_LEAK_DETECTED",
        )
    return sanitized


def _compute_step_diff(
    parent: DistilledScriptVersion | None,
    new_steps: Sequence[DistilledStep],
    new_required_params: Sequence[RequiredParamSpec],
    new_amt_cols: Sequence[str],
    new_qty_cols: Sequence[str],
) -> ScriptDiffSummary:
    if parent is None:
        return ScriptDiffSummary(parent_version=None, items=())

    items: list[ScriptDiffItem] = []
    old_steps = list(parent.steps)
    max_len = max(len(old_steps), len(new_steps))
    for i in range(max_len):
        if i >= len(old_steps):
            ns = new_steps[i]
            items.append(
                ScriptDiffItem(
                    change_kind="ADDED",
                    step_index=ns.step_index,
                    detail=f"新增步骤 {ns.action}({ns.locator.role}:{ns.locator.accessible_name})",
                    after_summary=f"{ns.action}:{ns.locator.role}:{ns.locator.accessible_name}",
                )
            )
        elif i >= len(new_steps):
            os_ = old_steps[i]
            items.append(
                ScriptDiffItem(
                    change_kind="REMOVED",
                    step_index=os_.step_index,
                    detail=f"移除步骤 {os_.action}({os_.locator.role}:{os_.locator.accessible_name})",
                    before_summary=f"{os_.action}:{os_.locator.role}:{os_.locator.accessible_name}",
                )
            )
        else:
            os_ = old_steps[i]
            ns = new_steps[i]
            if os_.to_dict() != ns.to_dict():
                items.append(
                    ScriptDiffItem(
                        change_kind="MODIFIED",
                        step_index=ns.step_index,
                        detail=f"步骤 {ns.step_index} 定位器或参数变更",
                        before_summary=f"{os_.action}:{os_.locator.role}:{os_.locator.accessible_name}:{os_.action_value_template or os_.option_label_template}",
                        after_summary=f"{ns.action}:{ns.locator.role}:{ns.locator.accessible_name}:{ns.action_value_template or ns.option_label_template}",
                    )
                )

    if list(parent.amount_columns) != list(new_amt_cols) or list(parent.quantity_columns) != list(new_qty_cols):
        items.append(
            ScriptDiffItem(
                change_kind="MODIFIED",
                step_index=0,
                detail="附件解析列名配置变更",
                before_summary=f"amt={list(parent.amount_columns)} qty={list(parent.quantity_columns)}",
                after_summary=f"amt={list(new_amt_cols)} qty={list(new_qty_cols)}",
            )
        )
    old_keys = [p.field_key for p in parent.required_params]
    new_keys = [p.field_key for p in new_required_params]
    if old_keys != new_keys:
        items.append(
            ScriptDiffItem(
                change_kind="MODIFIED",
                step_index=0,
                detail="参数化字段清单变更",
                before_summary=",".join(old_keys),
                after_summary=",".join(new_keys),
            )
        )

    return ScriptDiffSummary(parent_version=parent.version, items=tuple(items))


class TrajectoryDistiller:
    """将已完成自主执行轨迹确定性编译为可跨同租户同站点复用的语义剧本。"""

    def distill_from_source_trace(
        self,
        source: TaskSourceTraceRecord,
        *,
        script_id: str,
        name: str = "",
        parent_version: DistilledScriptVersion | None = None,
        allow_business_vault_fields: bool = False,
        forbidden_secrets: Sequence[str] = (),
        target_status: ScriptVersionStatus = "DRAFT",
        now: datetime | None = None,
    ) -> DistilledScriptVersion:
        return self._compile(
            task_id=source.task_id,
            tenant_id=source.tenant_id,
            profile_id=source.profile_id,
            status=source.status,
            security_reason=source.security_reason,
            origin_script_id=source.origin_script_id,
            has_replay_steps=source.has_replay_steps,
            amount_columns=source.amount_columns,
            quantity_columns=source.quantity_columns,
            expected_fields=source.expected_fields,
            trace=source.trace,
            script_id=script_id,
            name=name or script_id,
            parent_version=parent_version,
            allow_business_vault_fields=allow_business_vault_fields,
            forbidden_secrets=forbidden_secrets,
            target_status=target_status,
            now=now,
        )

    def distill_from_run_state(
        self,
        state: AgentRunState,
        *,
        tenant_id: str,
        profile_id: str,
        script_id: str,
        name: str = "",
        parent_version: DistilledScriptVersion | None = None,
        origin_script_id: str | None = None,
        allow_business_vault_fields: bool = False,
        forbidden_secrets: Sequence[str] = (),
        target_status: ScriptVersionStatus = "DRAFT",
        now: datetime | None = None,
    ) -> DistilledScriptVersion:
        has_replay = any(r.execution_mode == "REPLAY_0TOKEN" for r in state.trace)
        return self._compile(
            task_id=state.task_id,
            tenant_id=tenant_id,
            profile_id=profile_id,
            status=state.status,
            security_reason=state.security_reason,
            origin_script_id=origin_script_id,
            has_replay_steps=has_replay,
            amount_columns=state.amount_columns,
            quantity_columns=state.quantity_columns,
            expected_fields=state.expected_fields,
            trace=state.trace,
            script_id=script_id,
            name=name or script_id,
            parent_version=parent_version,
            allow_business_vault_fields=allow_business_vault_fields,
            forbidden_secrets=forbidden_secrets,
            target_status=target_status,
            now=now,
        )

    def _compile(
        self,
        *,
        task_id: str,
        tenant_id: str,
        profile_id: str,
        status: str,
        security_reason: str,
        origin_script_id: str | None,
        has_replay_steps: bool,
        amount_columns: Sequence[str],
        quantity_columns: Sequence[str],
        expected_fields: Sequence[FieldExpectation],
        trace: Sequence[StepTraceRecord],
        script_id: str,
        name: str,
        parent_version: DistilledScriptVersion | None,
        allow_business_vault_fields: bool,
        forbidden_secrets: Sequence[str],
        target_status: ScriptVersionStatus,
        now: datetime | None,
    ) -> DistilledScriptVersion:
        if status != "COMPLETED":
            raise DistillationError(
                f"仅允许从 COMPLETED 任务蒸馏剧本，当前状态为 {status!r}",
                error_code="INVALID_SOURCE_TASK",
            )
        if (security_reason or "").strip():
            raise DistillationError(
                f"存在安全拦截记录的任务严禁蒸馏剧本: {security_reason}",
                error_code="INVALID_SOURCE_TASK",
            )
        if target_status == "DRAFT" and (origin_script_id is not None or has_replay_steps):
            raise DistillationError(
                "回放任务严禁被二次蒸馏为 DRAFT（请使用 vNext 提案机制）",
                error_code="REPLAY_TASK_CANNOT_REDISTILL",
            )

        # 1) 提取有效可执行步骤：仅保留 SUCCESS 与终局 L3_APPROVED
        effective_records: list[StepTraceRecord] = []
        for rec in trace:
            if rec.action is None:
                continue
            if rec.execution_status == "SUCCESS" or (
                rec.decision == "L3_APPROVED" and rec.execution_status == "SUCCESS"
            ):
                effective_records.append(rec)

        if not effective_records:
            raise DistillationError(
                "轨迹中不存在可蒸馏的成功执行步骤",
                error_code="INVALID_SOURCE_TASK",
            )

        # 2) 单任务单一凭证校验（防止同页多凭证被有损塌缩为单一逻辑槽）
        distinct_cred_ids: set[str] = set()
        for rec in effective_records:
            for candidate in (rec.action_value_template, rec.option_label_template):
                parsed_ph = BlindCredentialInjector.parse_placeholder(candidate)
                if parsed_ph is not None:
                    distinct_cred_ids.add(parsed_ph[0])
        if len(distinct_cred_ids) >= 2:
            raise DistillationError(
                f"同一轨迹存在多个不同 credential_id {sorted(distinct_cred_ids)}，禁止有损归一化为单一逻辑槽",
                error_code="MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED",
            )

        exp_by_key: dict[str, FieldExpectation] = {f.field_key: f for f in expected_fields}
        required_params_map: dict[str, RequiredParamSpec] = {}
        distilled_steps: list[DistilledStep] = []

        for idx, rec in enumerate(effective_records, start=1):
            action = rec.action
            assert action is not None
            if action == "pause_for_human" or action not in REPLAYABLE_ACTIONS:
                raise DistillationError(
                    f"步骤 {rec.step_index} 包含当前不支持回放的动作类型 {action!r}",
                    error_code="UNSUPPORTED_ACTION_IN_TRACE",
                )

            safe_role = _ensure_safe_text(rec.target_role, forbidden_secrets=forbidden_secrets)
            safe_name = _ensure_safe_text(rec.target_name, forbidden_secrets=forbidden_secrets)
            safe_testid = _ensure_safe_text(rec.target_testid, forbidden_secrets=forbidden_secrets)
            if not safe_role and action not in ("scroll", "wait_network_idle"):
                raise DistillationError(
                    f"步骤 {rec.step_index} 缺少目标控件语义 role，无法无 XPath 定位",
                    error_code="INVALID_SOURCE_TASK",
                )

            val_tpl = ""
            opt_tpl = ""
            file_tpl = ""
            matched_key = (rec.matched_field_key or "").strip()

            # 精确标签兜底匹配 expected_fields
            if not matched_key and action in ("fill", "select_option"):
                for exp in expected_fields:
                    if (exp.label and safe_name == exp.label) or (exp.field_key and safe_testid == exp.field_key):
                        matched_key = exp.field_key
                        break

            if action == "fill":
                raw_v = rec.action_value_template
                parsed_vault = BlindCredentialInjector.parse_placeholder(raw_v)
                if parsed_vault is not None:
                    if rec.phase == "BUSINESS" and not allow_business_vault_fields:
                        raise DistillationError(
                            f"步骤 {rec.step_index} 在 BUSINESS 阶段使用 Vault 字段 {parsed_vault[1]!r}，需由 SCRIPT_ADMIN 显式开启 allow_business_vault_fields",
                            error_code="BUSINESS_VAULT_DISALLOWED",
                        )
                    val_tpl = f"{{{{vault_field.{parsed_vault[1]}}}}}"
                elif (
                    target_status == "PROPOSAL_PENDING"
                    and rec.execution_mode == "REPLAY_0TOKEN"
                    and _VAULT_FIELD_SLOT_RE.match(raw_v)
                ):
                    vf_name = _VAULT_FIELD_SLOT_RE.match(raw_v).group(1)  # type: ignore[union-attr]
                    if rec.phase == "BUSINESS" and not allow_business_vault_fields:
                        raise DistillationError(
                            f"步骤 {rec.step_index} 在 BUSINESS 阶段使用 Vault 字段 {vf_name!r}，需由 SCRIPT_ADMIN 显式开启 allow_business_vault_fields",
                            error_code="BUSINESS_VAULT_DISALLOWED",
                        )
                    val_tpl = f"{{{{vault_field.{vf_name}}}}}"
                elif matched_key:
                    exp_obj = exp_by_key.get(matched_key)
                    required_params_map[matched_key] = RequiredParamSpec(
                        field_key=matched_key,
                        label=exp_obj.label if exp_obj else (safe_name or matched_key),
                        kind=exp_obj.kind if exp_obj else "text",
                    )
                    val_tpl = f"{{{{param.{matched_key}}}}}"
                elif (
                    target_status == "PROPOSAL_PENDING"
                    and rec.execution_mode == "REPLAY_0TOKEN"
                    and _PARAM_SLOT_RE.match(raw_v)
                ):
                    matched_key = _PARAM_SLOT_RE.match(raw_v).group(1)  # type: ignore[union-attr]
                    exp_obj = exp_by_key.get(matched_key)
                    required_params_map[matched_key] = RequiredParamSpec(
                        field_key=matched_key,
                        label=exp_obj.label if exp_obj else (safe_name or matched_key),
                        kind=exp_obj.kind if exp_obj else "text",
                    )
                    val_tpl = f"{{{{param.{matched_key}}}}}"
                else:
                    val_tpl = _ensure_safe_text(raw_v, forbidden_secrets=forbidden_secrets)

            elif action == "select_option":
                raw_opt = rec.option_label_template
                parsed_vault = BlindCredentialInjector.parse_placeholder(raw_opt)
                if parsed_vault is not None:
                    raise DistillationError(
                        "select_option 不允许携入 Vault 占位符",
                        error_code="UNSUPPORTED_ACTION_IN_TRACE",
                    )
                if matched_key:
                    exp_obj = exp_by_key.get(matched_key)
                    required_params_map[matched_key] = RequiredParamSpec(
                        field_key=matched_key,
                        label=exp_obj.label if exp_obj else (safe_name or matched_key),
                        kind=exp_obj.kind if exp_obj else "text",
                    )
                    opt_tpl = f"{{{{param.{matched_key}}}}}"
                elif (
                    target_status == "PROPOSAL_PENDING"
                    and rec.execution_mode == "REPLAY_0TOKEN"
                    and _PARAM_SLOT_RE.match(raw_opt)
                ):
                    matched_key = _PARAM_SLOT_RE.match(raw_opt).group(1)  # type: ignore[union-attr]
                    exp_obj = exp_by_key.get(matched_key)
                    required_params_map[matched_key] = RequiredParamSpec(
                        field_key=matched_key,
                        label=exp_obj.label if exp_obj else (safe_name or matched_key),
                        kind=exp_obj.kind if exp_obj else "text",
                    )
                    opt_tpl = f"{{{{param.{matched_key}}}}}"
                else:
                    opt_tpl = _ensure_safe_text(raw_opt, forbidden_secrets=forbidden_secrets)

            elif action == "upload_file":
                raw_fp = (rec.file_path_template or "").strip()
                if not _ATT_SLOT_RE.match(raw_fp):
                    raise DistillationError(
                        f"upload_file 步必须绑定相对附件索引槽位 {{{{attachment.<idx>}}}}，禁止固化宿主机路径 {raw_fp!r}",
                        error_code="INVALID_SOURCE_TASK",
                    )
                file_tpl = raw_fp

            url_before_path = _extract_url_path(rec.url_before)
            url_after_path = _extract_url_path(rec.url_after)
            locator = SemanticLocator(
                role=safe_role,
                accessible_name=safe_name,
                testid=safe_testid,
                expected_phase=rec.phase,
                url_path_prefix=url_before_path,
            )
            dec_param = ""
            if matched_key and matched_key in exp_by_key and exp_by_key[matched_key].kind == "decimal":
                dec_param = matched_key

            assertion = StepAssertion(
                expected_url_path_prefix=url_after_path,
                expected_field_key=matched_key,
                expected_decimal_param=dec_param,
            )
            distilled_steps.append(
                DistilledStep(
                    step_index=idx,
                    action=action,
                    locator=locator,
                    action_value_template=val_tpl,
                    option_label_template=opt_tpl,
                    file_path_template=file_tpl,
                    matched_field_key=matched_key,
                    scroll_dx=rec.scroll_dx,
                    scroll_dy=rec.scroll_dy,
                    wait_timeout_ms=rec.wait_timeout_ms,
                    recorded_action_level=rec.action_level,
                    assertion=assertion,
                )
            )

        expected_templates: list[ExpectedFieldTemplate] = []
        for exp in expected_fields:
            if exp.field_key in required_params_map:
                tpl_val = f"{{{{param.{exp.field_key}}}}}"
            elif exp.field_key in ("total_amount_yuan", "item_count"):
                tpl_val = f"{{{{param.{exp.field_key}}}}}"
            else:
                tpl_val = _ensure_safe_text(exp.expected_value, forbidden_secrets=forbidden_secrets)
            expected_templates.append(
                ExpectedFieldTemplate(
                    field_key=exp.field_key,
                    label=exp.label,
                    expected_value_template=tpl_val,
                    kind=exp.kind,
                )
            )

        req_params_tuple = tuple(required_params_map.values())
        amt_tuple = tuple(str(x) for x in amount_columns)
        qty_tuple = tuple(str(x) for x in quantity_columns)
        steps_tuple = tuple(distilled_steps)
        exp_tpl_tuple = tuple(expected_templates)

        content_sha256 = compute_script_content_sha256(
            profile_id=profile_id,
            required_params=req_params_tuple,
            amount_columns=amt_tuple,
            quantity_columns=qty_tuple,
            allow_business_vault_fields=allow_business_vault_fields,
            steps=steps_tuple,
            expected_field_templates=exp_tpl_tuple,
        )
        diff_summary = _compute_step_diff(
            parent_version,
            steps_tuple,
            req_params_tuple,
            amt_tuple,
            qty_tuple,
        )
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        now_iso = now_dt.isoformat()
        next_ver = (parent_version.version + 1) if parent_version is not None else 1

        return DistilledScriptVersion(
            script_id=script_id,
            tenant_id=tenant_id,
            name=name,
            profile_id=profile_id,
            version=next_ver,
            status=target_status,
            parent_version=parent_version.version if parent_version is not None else None,
            source_task_id=task_id,
            last_seen_task_id=task_id,
            occurrence_count=1,
            required_params=req_params_tuple,
            amount_columns=amt_tuple,
            quantity_columns=qty_tuple,
            allow_business_vault_fields=allow_business_vault_fields,
            steps=steps_tuple,
            expected_field_templates=exp_tpl_tuple,
            diff_summary=diff_summary,
            content_sha256=content_sha256,
            created_at_iso=now_iso,
            updated_at_iso=now_iso,
        )
