"""W07 审计录像帧脱敏、压缩与 TTL/FIFO 配额回收引擎。"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any, Sequence
from uuid import uuid4

from PIL import Image, ImageDraw, ImageFilter

from core.audit_models import (
    AuditEventKind,
    AuditFrameArtifact,
    DiskReclaimReport,
    ReclaimReason,
    SensitiveMaskBox,
    SensitiveRegionKind,
)
from core.perception_models import AXSnapshot, BoundingBox
from core.privacy_sanitizer import _BANK_CONTEXT_RE, _ID_CARD_RE, _is_valid_gb11643_id
from core.settings import AppSettings, AuditImageFormat

MIN_BLUR_RADIUS: float = 8.0
LARGE_BOX_SHORT_EDGE_PX: int = 96
PIXELATE_BLOCK_PX: int = 14

_BYTES_PER_GB = Decimal(1024 * 1024 * 1024)
_SUPPORTED_IMAGE_SUFFIXES = {".webp", ".jpeg", ".jpg", ".png"}
_SAFE_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9_.-]+")

_CC_AUTOCOMPLETE = {"cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"}
_PWD_AUTOCOMPLETE = {"current-password", "new-password"}

_PWD_KEY_RE = re.compile(r"(password|passwd|pwd|passcode|密码|口令)", re.IGNORECASE)
_SECRET_KEY_RE = re.compile(
    r"(api_?key|access_?token|auth_?token|secret|private_?key|credential|密钥|私钥|口令串|令牌)",
    re.IGNORECASE,
)
_ID_KEY_RE = re.compile(
    r"(id_?card|id_?no|identity|resident_?id|citizen_?id|sfz|身份证|证件号)",
    re.IGNORECASE,
)
_BANK_KEY_RE = re.compile(
    r"(bank_?card|bank_?acct|bank_?account|card_?no|card_?number|acct_?no|银行卡|银行账号|对公账号|卡号)",
    re.IGNORECASE,
)
_PHONE_KEY_RE = re.compile(
    r"(phone|mobile|tel|cellphone|contact_?number|手机|联系电话|电话号码)",
    re.IGNORECASE,
)

_PHONE_VALUE_RE = re.compile(r"(?<!\d)1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_LABELED_BANK_DIGITS_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){15,18}\d(?!\d)")
_COMPACT_ID_CANDIDATE_RE = re.compile(r"(?<![0-9A-Za-z])([1-9]\d{5}(?:\s*-?\s*\d){11}[\s-]?[\dxX])(?![0-9A-Za-z])")

_FRAME_DOM_PROBE_JS = r"""
() => {
  const controls = [];
  const leafTexts = [];

  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return null;
    }
    const rect = el.getBoundingClientRect();
    if (!rect || rect.width < 4 || rect.height < 4) {
      return null;
    }
    return {
      x: Math.round(rect.left),
      y: Math.round(rect.top),
      width: Math.round(rect.width),
      height: Math.round(rect.height),
    };
  };

  const resolveLabelText = (el) => {
    const parts = [];
    if (el.labels && el.labels.length) {
      for (const lbl of el.labels) {
        if (lbl.innerText) parts.push(lbl.innerText.trim());
      }
    }
    if (el.id) {
      const explicit = document.querySelectorAll(`label[for="${CSS.escape(el.id)}"]`);
      for (const lbl of explicit) {
        if (lbl.innerText) parts.push(lbl.innerText.trim());
      }
    }
    const parentLabel = el.closest('label');
    if (parentLabel && parentLabel.innerText) {
      parts.push(parentLabel.innerText.trim());
    }
    const prev = el.previousElementSibling;
    if (prev && ['LABEL', 'SPAN', 'TH', 'DT', 'TD', 'DIV'].includes(prev.tagName)) {
      const txt = (prev.innerText || '').trim();
      if (txt && txt.length <= 40) parts.push(txt);
    }
    const td = el.closest('td');
    if (td && td.previousElementSibling) {
      const txt = (td.previousElementSibling.innerText || '').trim();
      if (txt && txt.length <= 40) parts.push(txt);
    }
    return [...new Set(parts.filter(Boolean))].join(' ');
  };

  const controlNodes = document.querySelectorAll(
    'input, textarea, [contenteditable="true"], [role="textbox"]'
  );
  for (const el of controlNodes) {
    const rect = isVisible(el);
    if (!rect) continue;
    const tag = el.tagName.toLowerCase();
    const inputType = (el.getAttribute('type') || (tag === 'input' ? 'text' : tag)).toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'checkbox', 'radio', 'file'].includes(inputType)) {
      continue;
    }
    const rawVal = tag === 'input' || tag === 'textarea'
      ? (el.value || '')
      : (el.innerText || el.textContent || '');
    controls.push({
      tag,
      inputType,
      autocomplete: (el.getAttribute('autocomplete') || '').toLowerCase(),
      id: el.id || '',
      name: el.getAttribute('name') || '',
      testid: el.getAttribute('data-testid') || '',
      placeholder: el.getAttribute('placeholder') || '',
      ariaLabel: el.getAttribute('aria-label') || '',
      labelText: resolveLabelText(el),
      value: rawVal,
      rect,
    });
  }

  const textNodes = document.querySelectorAll(
    'span, p, div, td, th, dd, li, code, strong, b, label'
  );
  for (const el of textNodes) {
    if (el.children.length > 0) continue;
    const rect = isVisible(el);
    if (!rect) continue;
    const txt = (el.innerText || el.textContent || '').trim();
    if (!txt || txt.length > 256) continue;
    leafTexts.push({ text: txt, rect });
  }

  return { controls, leafTexts };
}
"""


class AuditChainRequiredError(RuntimeError):
    """未提供审计账本且未显式允许脱链删除时拒绝物理回收帧文件。"""


def compute_blur_radius(box: tuple[int, int, int, int] | SensitiveMaskBox | BoundingBox) -> float:
    """计算敏感区域最低高斯模糊半径，确保大面积框满足 min_side/6 且不低于 8.0。"""
    if isinstance(box, (SensitiveMaskBox, BoundingBox)):
        width = box.width
        height = box.height
    else:
        width = box[2]
        height = box[3]
    min_side = max(0, min(int(width), int(height)))
    return max(MIN_BLUR_RADIUS, min_side / 6.0)


def _safe_segment(raw: str, *, fallback: str) -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", raw.strip()).strip(".")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned


def _normalize_digits(raw: str) -> str:
    return re.sub(r"[\s-]+", "", raw)


def _classify_field_identity(control: dict[str, Any]) -> SensitiveRegionKind | None:
    """优先依据控件字段身份（type/autocomplete/id/name/label/placeholder）识别敏感框。"""
    input_type = str(control.get("inputType") or "").lower()
    autocomplete = str(control.get("autocomplete") or "").lower()
    if input_type == "password" or autocomplete in _PWD_AUTOCOMPLETE:
        return SensitiveRegionKind.PASSWORD
    if autocomplete in _CC_AUTOCOMPLETE:
        return SensitiveRegionKind.BANK_CARD

    identity_text = " ".join(
        str(control.get(k) or "")
        for k in ("id", "name", "testid", "placeholder", "ariaLabel", "labelText")
    ).strip()
    if not identity_text:
        return None
    if _PWD_KEY_RE.search(identity_text):
        return SensitiveRegionKind.PASSWORD
    if _SECRET_KEY_RE.search(identity_text):
        return SensitiveRegionKind.SECRET
    if _ID_KEY_RE.search(identity_text):
        return SensitiveRegionKind.ID_CARD
    if _BANK_KEY_RE.search(identity_text):
        return SensitiveRegionKind.BANK_CARD
    if _PHONE_KEY_RE.search(identity_text):
        return SensitiveRegionKind.PHONE
    return None


def _classify_value_regex(text: str) -> SensitiveRegionKind | None:
    """兜底按值形态识别合法 GB 11643 身份证、银行卡或手机号。"""
    if not text:
        return None
    for match in _ID_CARD_RE.finditer(text):
        if _is_valid_gb11643_id(match.group(0)):
            return SensitiveRegionKind.ID_CARD
    for match in _COMPACT_ID_CANDIDATE_RE.finditer(text):
        normalized = _normalize_digits(match.group(1)).upper()
        if len(normalized) == 18 and _is_valid_gb11643_id(normalized):
            return SensitiveRegionKind.ID_CARD
    if _BANK_CONTEXT_RE.search(text):
        return SensitiveRegionKind.BANK_CARD
    for match in _LABELED_BANK_DIGITS_RE.finditer(text):
        digits = _normalize_digits(match.group(0))
        if 16 <= len(digits) <= 19:
            return SensitiveRegionKind.BANK_CARD
    if _PHONE_VALUE_RE.search(text):
        return SensitiveRegionKind.PHONE
    return None


def _to_mask_box(
    rect: dict[str, Any],
    *,
    offset_x: int,
    offset_y: int,
    kind: SensitiveRegionKind,
    source: str,
    label: str = "",
) -> SensitiveMaskBox | None:
    width = int(round(float(rect.get("width", 0))))
    height = int(round(float(rect.get("height", 0))))
    if width <= 0 or height <= 0:
        return None
    x = max(0, int(round(float(rect.get("x", 0)))) + offset_x)
    y = max(0, int(round(float(rect.get("y", 0)))) + offset_y)
    radius = compute_blur_radius((x, y, width, height))
    return SensitiveMaskBox(
        x=x,
        y=y,
        width=width,
        height=height,
        kind=kind,
        source=source,
        blur_radius=radius,
        pixelated_solid=min(width, height) >= LARGE_BOX_SHORT_EDGE_PX,
        label=label,
    )


def _deduplicate_boxes(boxes: Sequence[SensitiveMaskBox]) -> list[SensitiveMaskBox]:
    seen: dict[tuple[int, int, int, int, SensitiveRegionKind], SensitiveMaskBox] = {}
    for box in boxes:
        key = (box.x, box.y, box.width, box.height, box.kind)
        if key not in seen or box.source == "field_identity":
            seen[key] = box
    return list(seen.values())


class AuditFrameStore:
    """审计录像帧脱敏压缩与磁盘治理存储。"""

    def __init__(
        self,
        *,
        settings: AppSettings | None = None,
        base_dir: Path | str | None = None,
        retention_days: int | None = None,
        max_disk_gb: Decimal | None = None,
        image_format: AuditImageFormat | None = None,
        image_quality: int | None = None,
    ) -> None:
        cfg = settings or AppSettings.from_env()
        self.base_dir = Path(base_dir) if base_dir is not None else Path(cfg.audit_frames_dir)
        self.retention_days = retention_days if retention_days is not None else cfg.audit_frame_retention_days
        self.max_disk_gb = max_disk_gb if max_disk_gb is not None else cfg.audit_max_disk_gb
        self.image_format: AuditImageFormat = image_format or cfg.audit_image_format
        self.image_quality = image_quality if image_quality is not None else cfg.audit_image_quality

    def resolve_frame_path(self, rel_path: str) -> Path:
        """安全解析相对帧路径，禁止目录穿越出审计根目录。"""
        base_resolved = self.base_dir.resolve()
        candidate = (base_resolved / rel_path).resolve()
        if candidate != base_resolved and base_resolved not in candidate.parents:
            raise ValueError(f"非法帧路径越界: {rel_path}")
        return candidate

    async def detect_sensitive_boxes(
        self,
        page: Any,
        *,
        snapshot: AXSnapshot | None = None,
    ) -> list[SensitiveMaskBox]:
        """跨主页面与同源/跨域 iframe 检测需要脱敏的敏感区域边界框。"""
        detected: list[SensitiveMaskBox] = []
        main_frame = getattr(page, "main_frame", None)
        frames = list(getattr(page, "frames", ()) or ())

        for frame in frames:
            offset_x = 0
            offset_y = 0
            if main_frame is not None and frame != main_frame:
                try:
                    frame_el = await frame.frame_element()
                    bb = await frame_el.bounding_box() if frame_el is not None else None
                except Exception:
                    bb = None
                if not bb or bb.get("width", 0) <= 0 or bb.get("height", 0) <= 0:
                    continue
                offset_x = int(round(float(bb["x"])))
                offset_y = int(round(float(bb["y"])))

            try:
                dom_data = await frame.evaluate(_FRAME_DOM_PROBE_JS)
            except Exception:
                continue

            for ctrl in dom_data.get("controls", ()):
                kind = _classify_field_identity(ctrl)
                source = "field_identity"
                if kind is None:
                    kind = _classify_value_regex(str(ctrl.get("value") or ""))
                    source = "value_regex"
                if kind is None:
                    continue
                label = str(
                    ctrl.get("id")
                    or ctrl.get("name")
                    or ctrl.get("testid")
                    or ctrl.get("labelText")
                    or ctrl.get("placeholder")
                    or ""
                )[:40]
                box = _to_mask_box(
                    ctrl["rect"],
                    offset_x=offset_x,
                    offset_y=offset_y,
                    kind=kind,
                    source=source,
                    label=label,
                )
                if box is not None:
                    detected.append(box)

            for leaf in dom_data.get("leafTexts", ()):
                kind = _classify_value_regex(str(leaf.get("text") or ""))
                if kind is None:
                    continue
                box = _to_mask_box(
                    leaf["rect"],
                    offset_x=offset_x,
                    offset_y=offset_y,
                    kind=kind,
                    source="value_regex",
                )
                if box is not None:
                    detected.append(box)

        if snapshot is not None:
            for node in snapshot.nodes:
                if node.bbox is None or not node.visible:
                    continue
                node_kind = _classify_field_identity(
                    {
                        "inputType": "password" if node.role == "password" else node.role,
                        "id": node.dom_id or "",
                        "name": node.name or "",
                        "testid": node.testid or "",
                        "placeholder": node.placeholder or "",
                        "ariaLabel": node.name or "",
                        "labelText": node.name or "",
                    }
                )
                source = "field_identity"
                if node_kind is None:
                    node_kind = _classify_value_regex(node.value_preview or node.name or "")
                    source = "value_regex"
                if node_kind is None:
                    continue
                detected.append(
                    SensitiveMaskBox(
                        x=max(0, int(node.bbox.x)),
                        y=max(0, int(node.bbox.y)),
                        width=int(node.bbox.width),
                        height=int(node.bbox.height),
                        kind=node_kind,
                        source=source,
                        blur_radius=compute_blur_radius(node.bbox),
                        pixelated_solid=min(int(node.bbox.width), int(node.bbox.height)) >= LARGE_BOX_SHORT_EDGE_PX,
                        label=(node.dom_id or node.name or "")[:40],
                    )
                )

        return _deduplicate_boxes(detected)

    def mask_and_compress(
        self,
        image_bytes: bytes,
        boxes: Sequence[SensitiveMaskBox],
        *,
        image_format: AuditImageFormat | None = None,
        quality: int | None = None,
    ) -> tuple[bytes, int, int, tuple[SensitiveMaskBox, ...]]:
        """对敏感框执行高斯模糊（大框叠像素化+实色遮罩），再编码为有损 WebP/JPEG。"""
        fmt = image_format or self.image_format
        qual = quality if quality is not None else self.image_quality

        with Image.open(BytesIO(image_bytes)) as src:
            img = src.convert("RGB")

        img_w, img_h = img.size
        applied: list[SensitiveMaskBox] = []
        for box in boxes:
            x1 = max(0, min(img_w, int(box.x)))
            y1 = max(0, min(img_h, int(box.y)))
            x2 = max(0, min(img_w, int(box.x) + int(box.width)))
            y2 = max(0, min(img_h, int(box.y) + int(box.height)))
            rw = x2 - x1
            rh = y2 - y1
            if rw <= 0 or rh <= 0:
                continue

            radius = compute_blur_radius((x1, y1, rw, rh))
            large_box = min(rw, rh) >= LARGE_BOX_SHORT_EDGE_PX

            region = img.crop((x1, y1, x2, y2)).filter(ImageFilter.GaussianBlur(radius=radius))
            if large_box:
                dw = max(1, rw // PIXELATE_BLOCK_PX)
                dh = max(1, rh // PIXELATE_BLOCK_PX)
                pixelated = region.resize((dw, dh), Image.Resampling.BILINEAR).resize(
                    (rw, rh),
                    Image.Resampling.NEAREST,
                )
                draw = ImageDraw.Draw(pixelated)
                draw.rectangle([(0, 0), (rw, rh)], fill=(24, 28, 34))
                region = pixelated

            img.paste(region, (x1, y1))
            applied.append(
                SensitiveMaskBox(
                    x=x1,
                    y=y1,
                    width=rw,
                    height=rh,
                    kind=box.kind,
                    source=box.source,
                    blur_radius=radius,
                    pixelated_solid=large_box,
                    label=box.label,
                )
            )

        out = BytesIO()
        if fmt == "webp":
            img.save(out, format="WEBP", quality=qual, method=4)
        elif fmt == "jpeg":
            img.save(out, format="JPEG", quality=qual, optimize=True)
        else:
            raise ValueError(f"不支持的审计图像格式: {fmt}")

        return out.getvalue(), img_w, img_h, tuple(applied)

    def save_frame(
        self,
        task_id: str,
        image_bytes: bytes,
        *,
        boxes: Sequence[SensitiveMaskBox] = (),
        step_index: int = 0,
        frame_id: str | None = None,
        captured_at: datetime | None = None,
        image_format: AuditImageFormat | None = None,
        quality: int | None = None,
    ) -> AuditFrameArtifact:
        """脱敏压缩并写入单帧到任务目录，返回不可变帧产物描述。"""
        fmt = image_format or self.image_format
        safe_task = _safe_segment(task_id, fallback="task-unknown")
        eff_time = captured_at or datetime.now(UTC)
        if eff_time.tzinfo is None:
            eff_time = eff_time.replace(tzinfo=UTC)
        eff_frame_id = _safe_segment(
            frame_id or f"f{step_index:04d}_{uuid4().hex[:10]}",
            fallback=f"f_{uuid4().hex[:10]}",
        )

        encoded, width, height, applied_boxes = self.mask_and_compress(
            image_bytes,
            boxes,
            image_format=fmt,
            quality=quality,
        )
        rel_path = f"{safe_task}/{eff_frame_id}.{fmt}"
        abs_path = self.resolve_frame_path(rel_path)
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        abs_path.write_bytes(encoded)
        if captured_at is not None:
            ts = eff_time.timestamp()
            os.utime(abs_path, (ts, ts))

        sha256_hex = hashlib.sha256(encoded).hexdigest()
        return AuditFrameArtifact(
            frame_id=eff_frame_id,
            task_id=safe_task,
            rel_path=rel_path,
            abs_path=str(abs_path),
            image_format=fmt,
            width=width,
            height=height,
            byte_size=len(encoded),
            sha256=sha256_hex,
            captured_at=eff_time.isoformat(),
            masked_regions=applied_boxes,
        )

    async def capture_and_save_page_frame(
        self,
        page: Any,
        task_id: str,
        *,
        step_index: int = 0,
        extra_boxes: Sequence[SensitiveMaskBox] = (),
        snapshot: AXSnapshot | None = None,
        frame_id: str | None = None,
        captured_at: datetime | None = None,
        image_format: AuditImageFormat | None = None,
        quality: int | None = None,
    ) -> AuditFrameArtifact:
        """探测页面敏感区域、截取当前视口 PNG 并完成脱敏压缩落盘。"""
        auto_boxes = await self.detect_sensitive_boxes(page, snapshot=snapshot)
        merged_boxes = _deduplicate_boxes([*auto_boxes, *extra_boxes])
        raw_png = await page.screenshot(type="png")
        return self.save_frame(
            task_id,
            raw_png,
            boxes=merged_boxes,
            step_index=step_index,
            frame_id=frame_id,
            captured_at=captured_at,
            image_format=image_format,
            quality=quality,
        )

    def disk_usage_bytes(self) -> int:
        """统计当前审计帧目录总占用字节数。"""
        if not self.base_dir.exists():
            return 0
        total = 0
        for path in self.base_dir.rglob("*"):
            if path.is_file() and path.suffix.lower() in _SUPPORTED_IMAGE_SUFFIXES:
                total += path.stat().st_size
        return total

    def reclaim_storage(
        self,
        *,
        chain_store: Any | None = None,
        now: datetime | None = None,
        retention_days: int | None = None,
        max_disk_bytes: int | None = None,
        allow_unchained_delete: bool = False,
    ) -> DiskReclaimReport:
        """按 TTL 过期与 FIFO 磁盘上限清理旧帧；淘汰前校验账本可入链。"""
        eff_now = now or datetime.now(UTC)
        if eff_now.tzinfo is None:
            eff_now = eff_now.replace(tzinfo=UTC)
        eff_days = retention_days if retention_days is not None else self.retention_days
        eff_max_bytes = (
            max_disk_bytes
            if max_disk_bytes is not None
            else int(self.max_disk_gb * _BYTES_PER_GB)
        )

        if not self.base_dir.exists():
            return DiskReclaimReport(
                deleted_files=0,
                freed_bytes=0,
                remaining_bytes=0,
                ttl_deleted=0,
                quota_deleted=0,
                unchained_reclaims=0,
                reclaimed_frame_ids=(),
            )

        base_resolved = self.base_dir.resolve()
        records: list[tuple[float, str, Path, int, str, str]] = []
        for path in self.base_dir.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in _SUPPORTED_IMAGE_SUFFIXES:
                continue
            stat = path.stat()
            rel_path = path.resolve().relative_to(base_resolved).as_posix()
            task_id = path.parent.name if path.parent.resolve() != base_resolved else "task-unknown"
            frame_id = path.stem
            records.append((stat.st_mtime, rel_path, path, stat.st_size, task_id, frame_id))

        cutoff_ts = (eff_now - timedelta(days=eff_days)).timestamp()
        ttl_victims: list[tuple[float, str, Path, int, str, str, ReclaimReason]] = []
        survivors: list[tuple[float, str, Path, int, str, str]] = []
        for rec in records:
            if rec[0] < cutoff_ts:
                ttl_victims.append((*rec, ReclaimReason.TTL))
            else:
                survivors.append(rec)

        survivors.sort(key=lambda item: (item[0], item[1]))
        remaining_bytes = sum(item[3] for item in survivors)
        quota_victims: list[tuple[float, str, Path, int, str, str, ReclaimReason]] = []
        idx = 0
        while remaining_bytes > eff_max_bytes and idx < len(survivors):
            victim = survivors[idx]
            quota_victims.append((*victim, ReclaimReason.QUOTA))
            remaining_bytes -= victim[3]
            idx += 1

        all_victims = [*ttl_victims, *quota_victims]
        if all_victims and chain_store is None and not allow_unchained_delete:
            raise AuditChainRequiredError(
                "reclaim_storage 需要传入 chain_store 记录 FRAME_RECLAIMED；"
                "若确认脱链清理请显式设置 allow_unchained_delete=True"
            )

        deleted_files = 0
        freed_bytes = 0
        ttl_deleted = 0
        quota_deleted = 0
        unchained_reclaims = 0
        reclaimed_ids: list[str] = []

        for _mtime, rel_path, path, size, task_id, frame_id, reason in all_victims:
            frame_sha256 = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
            path.unlink(missing_ok=True)
            if chain_store is not None:
                chain_store.append_event(
                    task_id=task_id,
                    step_index=-1,
                    actor_role="SYSTEM",
                    actor_id="audit-reclaimer",
                    event_kind=AuditEventKind.FRAME_RECLAIMED,
                    target_url="",
                    payload={
                        "reason": reason.value,
                        "freed_bytes": size,
                        "reclaimed_at": eff_now.isoformat(),
                    },
                    frame_id=frame_id,
                    frame_rel_path=rel_path,
                    frame_sha256=frame_sha256,
                    created_at=eff_now,
                )
            else:
                unchained_reclaims += 1

            deleted_files += 1
            freed_bytes += size
            reclaimed_ids.append(frame_id)
            if reason == ReclaimReason.TTL:
                ttl_deleted += 1
            else:
                quota_deleted += 1

        return DiskReclaimReport(
            deleted_files=deleted_files,
            freed_bytes=freed_bytes,
            remaining_bytes=max(0, remaining_bytes),
            ttl_deleted=ttl_deleted,
            quota_deleted=quota_deleted,
            unchained_reclaims=unchained_reclaims,
            reclaimed_frame_ids=tuple(reclaimed_ids),
        )
