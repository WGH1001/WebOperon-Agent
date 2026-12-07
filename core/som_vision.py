# -*- coding: utf-8 -*-
"""W04 · 纯 Python（Pillow）ROI 局部裁剪（父容器 + 120px）与离线 SoM 编号绘制引擎（零 DOM 污染）。"""
from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import io
from typing import Sequence

from PIL import Image, ImageDraw, ImageFont

from core.perception_models import AXNode, AXSnapshot, BoundingBox, VisionFrame

_RATIO_QUANT = Decimal("0.0001")
_PALETTE = (
    (220, 38, 38),    # red
    (37, 99, 235),    # blue
    (5, 150, 105),    # emerald
    (217, 119, 6),    # amber
    (124, 58, 237),   # violet
)


def _quant_ratio(val: Decimal) -> Decimal:
    return val.quantize(_RATIO_QUANT, rounding=ROUND_HALF_UP)


def compute_roi_box(
    snapshot: AXSnapshot,
    focus_element_ids: Sequence[int],
    *,
    margin_px: int = 120,
    use_parent_container: bool = True,
) -> BoundingBox:
    """以目标控件及其局部父容器为锚点外扩 margin_px（默认 120px）生成视口安全 ROI 裁剪框。"""
    vw = max(1, snapshot.viewport_width)
    vh = max(1, snapshot.viewport_height)
    viewport_area = vw * vh

    selected_boxes: list[BoundingBox] = []
    for eid in focus_element_ids:
        node = snapshot.get_node(eid)
        if node is None:
            continue
        selected_boxes.append(node.bbox)
        if use_parent_container and node.parent_bbox is not None:
            if node.parent_bbox.area <= int(viewport_area * 0.65):
                selected_boxes.append(node.parent_bbox)

    if not selected_boxes:
        return BoundingBox(0, 0, vw, vh)

    min_x = min(b.x for b in selected_boxes)
    min_y = min(b.y for b in selected_boxes)
    max_r = max(b.right for b in selected_boxes)
    max_b = max(b.bottom for b in selected_boxes)

    union_box = BoundingBox(x=min_x, y=min_y, width=max(1, max_r - min_x), height=max(1, max_b - min_y))
    roi = union_box.expand(margin_px, vw, vh)

    min_w = min(320, vw)
    min_h = min(240, vh)
    if roi.width < min_w or roi.height < min_h:
        cx, cy = roi.center
        target_w = max(roi.width, min_w)
        target_h = max(roi.height, min_h)
        nx = max(0, min(cx - target_w // 2, vw - target_w))
        ny = max(0, min(cy - target_h // 2, vh - target_h))
        roi = BoundingBox(x=nx, y=ny, width=target_w, height=target_h).clamp(vw, vh)

    return roi


def _encode_png(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _draw_som_annotations(
    base_img: Image.Image,
    nodes: Sequence[AXNode],
    *,
    crop_origin: tuple[int, int],
    scale_x: float,
    scale_y: float,
) -> Image.Image:
    annotated = base_img.copy().convert("RGB")
    draw = ImageDraw.Draw(annotated)
    font = ImageFont.load_default()
    img_w, img_h = annotated.size
    ox, oy = crop_origin

    for node in nodes:
        lx = int(round((node.bbox.x - ox) * scale_x))
        ly = int(round((node.bbox.y - oy) * scale_y))
        lw = max(4, int(round(node.bbox.width * scale_x)))
        lh = max(4, int(round(node.bbox.height * scale_y)))

        x0 = max(0, min(lx, img_w - 2))
        y0 = max(0, min(ly, img_h - 2))
        x1 = max(x0 + 1, min(lx + lw, img_w - 1))
        y1 = max(y0 + 1, min(ly + lh, img_h - 1))

        color = (220, 38, 38) if node.is_semantic_vacuum else _PALETTE[(node.element_id - 1) % len(_PALETTE)]
        draw.rectangle((x0, y0, x1, y1), outline=color, width=2)

        tag_text = f"[{node.element_id}]"
        tb = draw.textbbox((0, 0), tag_text, font=font)
        tw = (tb[2] - tb[0]) + 6
        th = (tb[3] - tb[1]) + 4
        tag_x = max(0, min(x0, img_w - tw))
        tag_y = y0 - th if y0 >= th else min(y0, img_h - th)
        draw.rectangle((tag_x, tag_y, tag_x + tw, tag_y + th), fill=color)
        draw.text((tag_x + 3, tag_y + 2), tag_text, fill=(255, 255, 255), font=font)

    return annotated


class SoMVisionRenderer:
    """纯服务端 Pillow 双态视觉渲染器：同时产出无标注净图与高对比 SoM 编号帧。"""

    def render_full(
        self,
        clean_png_bytes: bytes,
        snapshot: AXSnapshot,
        *,
        max_long_edge: int = 1280,
    ) -> VisionFrame:
        with Image.open(io.BytesIO(clean_png_bytes)) as src_im:
            src_rgb = src_im.convert("RGB")
        src_w, src_h = src_rgb.size
        long_edge = max(src_w, src_h)

        if max_long_edge > 0 and long_edge > max_long_edge:
            ratio = max_long_edge / float(long_edge)
            out_w = max(1, int(round(src_w * ratio)))
            out_h = max(1, int(round(src_h * ratio)))
            clean_resized = src_rgb.resize((out_w, out_h), Image.Resampling.LANCZOS)
        else:
            out_w, out_h = src_w, src_h
            clean_resized = src_rgb

        scale_x = out_w / float(max(1, snapshot.viewport_width))
        scale_y = out_h / float(max(1, snapshot.viewport_height))
        visible_nodes = [n for n in snapshot.nodes if getattr(n, "in_viewport", True)]
        som_img = _draw_som_annotations(
            clean_resized,
            visible_nodes,
            crop_origin=(0, 0),
            scale_x=scale_x,
            scale_y=scale_y,
        )

        src_pixels = Decimal(src_w * src_h)
        out_pixels = Decimal(out_w * out_h)
        reduction = Decimal("1") - (out_pixels / src_pixels) if src_pixels > 0 else Decimal("0")

        return VisionFrame(
            mode="full",
            clean_png_bytes=_encode_png(clean_resized),
            som_png_bytes=_encode_png(som_img),
            source_size=(src_w, src_h),
            output_size=(out_w, out_h),
            crop_box=BoundingBox(0, 0, snapshot.viewport_width, snapshot.viewport_height),
            visible_element_ids=tuple(n.element_id for n in visible_nodes),
            pixel_reduction_ratio=_quant_ratio(reduction),
        )

    def render_roi(
        self,
        clean_png_bytes: bytes,
        snapshot: AXSnapshot,
        focus_element_ids: Sequence[int],
        *,
        margin_px: int = 120,
        use_parent_container: bool = True,
    ) -> VisionFrame:
        with Image.open(io.BytesIO(clean_png_bytes)) as src_im:
            src_rgb = src_im.convert("RGB")
        src_w, src_h = src_rgb.size

        roi_vp = compute_roi_box(
            snapshot,
            focus_element_ids,
            margin_px=margin_px,
            use_parent_container=use_parent_container,
        )
        # 将视口坐标的 ROI 映射至截图物理像素坐标（适配 DPR>=1）
        sx = src_w / float(max(1, snapshot.viewport_width))
        sy = src_h / float(max(1, snapshot.viewport_height))
        px_left = max(0, min(int(round(roi_vp.x * sx)), src_w - 1))
        px_top = max(0, min(int(round(roi_vp.y * sy)), src_h - 1))
        px_right = max(px_left + 1, min(int(round(roi_vp.right * sx)), src_w))
        px_bottom = max(px_top + 1, min(int(round(roi_vp.bottom * sy)), src_h))

        cropped = src_rgb.crop((px_left, px_top, px_right, px_bottom))
        out_w, out_h = cropped.size

        visible_nodes: list[AXNode] = []
        for node in snapshot.nodes:
            if not getattr(node, "in_viewport", True):
                continue
            cx, cy = node.bbox.center
            if roi_vp.x <= cx <= roi_vp.right and roi_vp.y <= cy <= roi_vp.bottom:
                visible_nodes.append(node)

        som_img = _draw_som_annotations(
            cropped,
            visible_nodes,
            crop_origin=(roi_vp.x, roi_vp.y),
            scale_x=sx,
            scale_y=sy,
        )

        src_pixels = Decimal(src_w * src_h)
        out_pixels = Decimal(out_w * out_h)
        reduction = Decimal("1") - (out_pixels / src_pixels) if src_pixels > 0 else Decimal("0")

        return VisionFrame(
            mode="roi",
            clean_png_bytes=_encode_png(cropped),
            som_png_bytes=_encode_png(som_img),
            source_size=(src_w, src_h),
            output_size=(out_w, out_h),
            crop_box=roi_vp,
            visible_element_ids=tuple(n.element_id for n in visible_nodes),
            pixel_reduction_ratio=_quant_ratio(reduction),
        )
