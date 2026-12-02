"""W07 审计录像帧脱敏、磁盘配额与不可篡改哈希链数据契约。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from core.settings import AuditImageFormat


class AuditEventKind(StrEnum):
    """审计账本事件类型。"""

    TASK_STARTED = "TASK_STARTED"
    ACTION_PLANNED = "ACTION_PLANNED"
    ACTION_EXECUTED = "ACTION_EXECUTED"
    FRAME_CAPTURED = "FRAME_CAPTURED"
    L3_APPROVAL_REQUESTED = "L3_APPROVAL_REQUESTED"
    L3_APPROVAL_DECISION = "L3_APPROVAL_DECISION"
    SELF_APPROVAL = "SELF_APPROVAL"
    HUMAN_TAKEOVER = "HUMAN_TAKEOVER"
    SECURITY_ALERT = "SECURITY_ALERT"
    FRAME_RECLAIMED = "FRAME_RECLAIMED"
    TASK_COMPLETED = "TASK_COMPLETED"
    TASK_FAILED = "TASK_FAILED"
    ALLOWLIST_PROFILE_CREATED = "ALLOWLIST_PROFILE_CREATED"
    ALLOWLIST_PROFILE_UPDATED = "ALLOWLIST_PROFILE_UPDATED"
    ALLOWLIST_PROFILE_DISABLED = "ALLOWLIST_PROFILE_DISABLED"
    ALLOWLIST_PROFILE_ENABLED = "ALLOWLIST_PROFILE_ENABLED"
    ALLOWLIST_PROFILE_REAUTH_FAILED = "ALLOWLIST_PROFILE_REAUTH_FAILED"
    VAULT_CREDENTIAL_CREATED = "VAULT_CREDENTIAL_CREATED"
    VAULT_CREDENTIAL_ROTATED = "VAULT_CREDENTIAL_ROTATED"
    VAULT_CREDENTIAL_REVOKED = "VAULT_CREDENTIAL_REVOKED"
    VAULT_CREDENTIAL_REAUTH_FAILED = "VAULT_CREDENTIAL_REAUTH_FAILED"
    USER_CREATED = "USER_CREATED"
    USER_UPDATED = "USER_UPDATED"
    USER_PASSWORD_RESET = "USER_PASSWORD_RESET"
    USER_PASSWORD_CHANGED = "USER_PASSWORD_CHANGED"
    TENANT_POLICY_UPDATED = "TENANT_POLICY_UPDATED"


class SensitiveRegionKind(StrEnum):
    """截图脱敏识别到的敏感区域类型。"""

    PASSWORD = "PASSWORD"
    ID_CARD = "ID_CARD"
    BANK_CARD = "BANK_CARD"
    PHONE = "PHONE"
    SECRET = "SECRET"


class ReclaimReason(StrEnum):
    """审计帧回收原因。"""

    TTL = "TTL"
    QUOTA = "QUOTA"


class FrameStatusKind(StrEnum):
    """审计取证包中单个录像帧的核验状态。"""

    ON_DISK = "ON_DISK"
    TAMPERED = "TAMPERED"
    RECLAIMED_BY_POLICY = "RECLAIMED_BY_POLICY"
    MISSING_UNEXPLAINED = "MISSING_UNEXPLAINED"


@dataclass(frozen=True)
class SensitiveMaskBox:
    """单处被脱敏遮罩区域。"""

    x: int
    y: int
    width: int
    height: int
    kind: SensitiveRegionKind
    source: str = "field_identity"
    blur_radius: float = 8.0
    pixelated_solid: bool = False
    label: str = ""


@dataclass(frozen=True)
class AuditFrameArtifact:
    """落盘后的脱敏审计录像帧产物。"""

    frame_id: str
    task_id: str
    rel_path: str
    abs_path: str
    image_format: AuditImageFormat
    width: int
    height: int
    byte_size: int
    sha256: str
    captured_at: str
    masked_regions: tuple[SensitiveMaskBox, ...] = ()


@dataclass(frozen=True)
class DiskReclaimReport:
    """磁盘 TTL 与 FIFO 配额回收结果。"""

    deleted_files: int
    freed_bytes: int
    remaining_bytes: int
    ttl_deleted: int
    quota_deleted: int
    unchained_reclaims: int = 0
    reclaimed_frame_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditChainEntry:
    """不可篡改哈希链单条记录。"""

    seq: int
    event_id: str
    task_id: str
    step_index: int
    actor_role: str
    actor_id: str
    event_kind: AuditEventKind
    target_url: str
    payload_json: str
    frame_id: str | None
    frame_rel_path: str | None
    frame_sha256: str | None
    prev_hash: str
    entry_hash: str
    created_at: str
    created_at_ts: datetime | None = None


@dataclass(frozen=True)
class ChainVerificationReport:
    """哈希链全量校验结果。"""

    valid: bool
    total_entries: int
    first_broken_seq: int | None = None
    reason: str | None = None
    tip_hash: str = ""


@dataclass(frozen=True)
class FrameRetentionStatus:
    """单个录像帧的在盘与完整性状态。"""

    frame_id: str
    frame_rel_path: str
    recorded_sha256: str | None
    actual_sha256: str | None
    status: FrameStatusKind
    reclaim_reason: ReclaimReason | None = None
    reclaimed_at: str | None = None


@dataclass(frozen=True)
class TaskAuditBundle:
    """单任务的完整审计取证包。"""

    task_id: str
    entries: tuple[AuditChainEntry, ...]
    frame_statuses: tuple[FrameRetentionStatus, ...]
    chain_verification: ChainVerificationReport
