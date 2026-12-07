# -*- coding: utf-8 -*-
"""W04 · 双模页面感知（AXTree + ROI SoM）核心不可变数据模型。"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

VLMTriggerReason = Literal[
    "SEMANTIC_VACUUM",
    "STAGNATION_HEAL",
    "CAPTCHA_OR_AUTH_CHALLENGE",
    "L3_PRE_SUBMIT_EVIDENCE",
]


@dataclass(frozen=True)
class BoundingBox:
    """页面或裁剪图像坐标系中的整数矩形边界框。"""

    x: int
    y: int
    width: int
    height: int

    @property
    def right(self) -> int:
        return self.x + self.width

    @property
    def bottom(self) -> int:
        return self.y + self.height

    @property
    def area(self) -> int:
        return max(0, self.width) * max(0, self.height)

    @property
    def center(self) -> tuple[int, int]:
        return (self.x + self.width // 2, self.y + self.height // 2)

    def intersects(self, other: "BoundingBox") -> bool:
        return not (
            self.right <= other.x
            or other.right <= self.x
            or self.bottom <= other.y
            or other.bottom <= self.y
        )

    def clamp(self, viewport_width: int, viewport_height: int) -> "BoundingBox":
        vw = max(1, viewport_width)
        vh = max(1, viewport_height)
        x0 = max(0, min(self.x, vw - 1))
        y0 = max(0, min(self.y, vh - 1))
        x1 = max(x0 + 1, min(self.right, vw))
        y1 = max(y0 + 1, min(self.bottom, vh))
        return BoundingBox(x=x0, y=y0, width=x1 - x0, height=y1 - y0)

    def expand(self, margin_px: int, viewport_width: int, viewport_height: int) -> "BoundingBox":
        expanded = BoundingBox(
            x=self.x - margin_px,
            y=self.y - margin_px,
            width=self.width + 2 * margin_px,
            height=self.height + 2 * margin_px,
        )
        return expanded.clamp(viewport_width, viewport_height)


@dataclass(frozen=True)
class AXNode:
    """统一映射全局编号 [1..N] 的无障碍交互节点（主文档与同源/跨域 iframe 同源编码）。"""

    element_id: int
    role: str
    name: str
    tag_name: str
    value: str = ""
    placeholder: str = ""
    required: bool = False
    disabled: bool = False
    expanded: bool | None = None
    selected: bool | None = None
    action_level_hint: str = ""
    testid: str = ""
    frame_id: str = "main"
    bbox: BoundingBox = BoundingBox(0, 0, 1, 1)
    parent_bbox: BoundingBox | None = None
    is_semantic_vacuum: bool = False
    css_selector: str = ""
    checked: bool | None = None
    in_viewport: bool = True
    group_label: str = ""

    def format_compact_line(self) -> str:
        safe_name = self.name.replace('"', '\\"')
        attrs: list[str] = []
        if self.value:
            attrs.append(f'value="{self.value.replace(chr(34), chr(92) + chr(34))}"')
        elif self.placeholder:
            attrs.append(f'placeholder="{self.placeholder.replace(chr(34), chr(92) + chr(34))}"')
        if self.required:
            attrs.append("required=true")
        if self.disabled:
            attrs.append("disabled=true")
        if self.expanded is not None:
            attrs.append(f"expanded={'true' if self.expanded else 'false'}")
        if self.selected is not None:
            attrs.append(f"selected={'true' if self.selected else 'false'}")
        if self.checked is not None:
            attrs.append(f"checked={'true' if self.checked else 'false'}")
        if self.action_level_hint:
            attrs.append(f"level={self.action_level_hint}")
        if self.frame_id != "main":
            attrs.append(f"frame={self.frame_id}")
        if self.is_semantic_vacuum:
            attrs.append("SEMANTIC_VACUUM")

        label_part = f'"{safe_name}"' if self.name else '""'
        attr_str = f" ({', '.join(attrs)})" if attrs else ""
        return f"[{self.element_id}] {self.role} {label_part}{attr_str}"


@dataclass(frozen=True)
class AXSnapshot:
    """单步页面无障碍树压缩快照与确定性结构指纹。"""

    url: str
    title: str
    viewport_width: int
    viewport_height: int
    nodes: tuple[AXNode, ...]
    compact_text: str
    dom_hash: str
    semantic_vacuum_ids: tuple[int, ...]
    has_canvas: bool
    has_captcha_challenge: bool
    captcha_element_ids: tuple[int, ...]
    frame_count: int
    cdp_node_count: int
    page_text_excerpt: str = ""
    scroll_y: int = 0
    scroll_height: int = 0

    def get_node(self, element_id: int) -> AXNode | None:
        for node in self.nodes:
            if node.element_id == element_id:
                return node
        return None


@dataclass(frozen=True)
class VLMTriggerDecision:
    """严格 4 类 VLM 按需唤醒门控决策。"""

    should_trigger: bool
    reasons: tuple[VLMTriggerReason, ...]
    focus_element_ids: tuple[int, ...]
    prefer_roi: bool


@dataclass(frozen=True)
class VisionFrame:
    """双态视觉渲染产物（纯净缩放/裁剪帧 + 离线 Pillow SoM 编号帧）。"""

    mode: Literal["full", "roi"]
    clean_png_bytes: bytes
    som_png_bytes: bytes
    source_size: tuple[int, int]
    output_size: tuple[int, int]
    crop_box: BoundingBox
    visible_element_ids: tuple[int, ...]
    pixel_reduction_ratio: Decimal


@dataclass(frozen=True)
class PerceptionBundle:
    """提供给上游规划器（W06）的双模页面感知融合包。"""

    snapshot: AXSnapshot
    trigger: VLMTriggerDecision
    vision_frame: VisionFrame | None
