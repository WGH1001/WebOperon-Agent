# -*- coding: utf-8 -*-
"""W07 自动化离线验收测试：审计录像帧脱敏压缩、TTL/FIFO 配额与只追加哈希链存储。"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from io import BytesIO
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace

from PIL import Image, ImageDraw, ImageStat
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from core.audit_chain_store import AuditChainStore, Base, ensure_append_only_triggers
from core.audit_frame_store import (
    LARGE_BOX_SHORT_EDGE_PX,
    MIN_BLUR_RADIUS,
    AuditChainRequiredError,
    AuditFrameStore,
    compute_blur_radius,
)
from core.audit_models import (
    AuditEventKind,
    FrameStatusKind,
    ReclaimReason,
    SensitiveMaskBox,
    SensitiveRegionKind,
)
from core.axtree_extractor import AXTreeExtractor
from core.browser_pool import AsyncBrowserPool, resolve_chromium_executable
from core.domain_allowlist import DomainAllowlistGuard
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.privacy_sanitizer import SecretLeakBlockedError
from core.settings import AppSettings
from range.mock_portal import RANGE_DEFAULT_PASSWORD, RANGE_DEFAULT_USERNAME, RangeStateStore
from range.server import RangeServer

ROOT = Path(__file__).resolve().parents[1]


def _skip_if_no_chromium() -> None:
    exe = resolve_chromium_executable()
    if exe and Path(exe).is_file():
        return
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            if Path(pw.chromium.executable_path).is_file():
                return
    except Exception:
        pass
    pytest.skip("Chromium binary unavailable in current environment")


def _make_high_contrast_png(width: int = 640, height: int = 480) -> bytes:
    img = Image.new("RGB", (width, height), (240, 244, 248))
    draw = ImageDraw.Draw(img)
    for x in range(20, 220, 6):
        draw.line([(x, 18), (x, 54)], fill=(10, 10, 10), width=3)
    for y in range(110, 260, 8):
        draw.line([(50, y), (290, y)], fill=(5, 5, 5), width=4)
    draw.rectangle([(420, 360), (580, 430)], fill=(30, 140, 220))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_settings_audit_paths_and_blur_radius_floor() -> None:
    default_cfg = AppSettings.from_env({})
    assert default_cfg.audit_frames_dir == "data/audit_frames"
    assert default_cfg.audit_db_path == "data/audit/audit.db"

    custom_cfg = AppSettings.from_env(
        {
            "AUDIT_FRAMES_DIR": "var/custom_frames",
            "AUDIT_DB_PATH": "var/custom_audit/chain.db",
            "AUDIT_IMAGE_FORMAT": "jpeg",
            "AUDIT_IMAGE_QUALITY": "68",
        }
    )
    assert custom_cfg.audit_frames_dir == "var/custom_frames"
    assert custom_cfg.audit_db_path == "var/custom_audit/chain.db"
    assert custom_cfg.audit_image_format == "jpeg"
    assert custom_cfg.audit_image_quality == 68

    assert compute_blur_radius((0, 0, 120, 30)) == MIN_BLUR_RADIUS
    assert compute_blur_radius((0, 0, 48, 48)) == MIN_BLUR_RADIUS
    assert compute_blur_radius((0, 0, 240, 180)) == pytest.approx(30.0)


def test_mask_and_compress_blur_large_box_solid_and_webp_jpeg_formats(tmp_path: Path) -> None:
    raw_png = _make_high_contrast_png()
    store = AuditFrameStore(base_dir=tmp_path / "frames")
    small_box = SensitiveMaskBox(x=20, y=18, width=190, height=36, kind=SensitiveRegionKind.PASSWORD)
    large_box = SensitiveMaskBox(x=50, y=110, width=240, height=150, kind=SensitiveRegionKind.SECRET)
    assert min(large_box.width, large_box.height) >= LARGE_BOX_SHORT_EDGE_PX

    webp_bytes, w, h, applied = store.mask_and_compress(raw_png, [small_box, large_box], image_format="webp", quality=72)
    assert (w, h) == (640, 480)
    assert webp_bytes[:4] == b"RIFF" and webp_bytes[8:12] == b"WEBP"
    assert applied[0].blur_radius == pytest.approx(8.0)
    assert applied[0].pixelated_solid is False
    assert applied[1].blur_radius == pytest.approx(150 / 6.0)
    assert applied[1].pixelated_solid is True

    with Image.open(BytesIO(raw_png)) as raw_img, Image.open(BytesIO(webp_bytes)) as masked_img:
        raw_small_std = max(ImageStat.Stat(raw_img.crop((20, 18, 210, 54))).stddev)
        masked_small_std = max(ImageStat.Stat(masked_img.crop((20, 18, 210, 54))).stddev)
        assert masked_small_std < raw_small_std * 0.55

        masked_large_std = max(ImageStat.Stat(masked_img.crop((60, 120, 280, 250))).stddev)
        assert masked_large_std < 8.0

        unmasked_mean = ImageStat.Stat(masked_img.crop((430, 370, 570, 420))).mean
        assert unmasked_mean[2] > unmasked_mean[0] + 100

    jpeg_bytes, jw, jh, _ = store.mask_and_compress(raw_png, [small_box], image_format="jpeg", quality=65)
    assert (jw, jh) == (640, 480)
    assert jpeg_bytes[:2] == b"\xff\xd8"


def test_field_identity_first_detects_empty_partial_and_formatted_sensitive_inputs(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    frame_store = AuditFrameStore(base_dir=tmp_path / "frames")

    child_html = """<!doctype html><html><body style="margin:8px">
      <input data-testid="api_secret_input" placeholder="API密钥" value="" style="width:180px;height:28px;display:block">
      <div style="margin-top:8px"><span id="plain_id">11010519491231002X</span></div>
    </body></html>"""
    main_html = f"""<!doctype html><html><body style="margin:12px">
      <div><input type="password" id="empty_pwd" value="" style="width:200px;height:28px"></div>
      <div><label for="id_in">身份证号</label><input id="id_in" value="110101" style="width:200px;height:28px"></div>
      <div><input name="bank_card_no" value="6222 - 0210 - 0001 - 2345" style="width:220px;height:28px"></div>
      <div><input placeholder="请输入联系人手机号" value="138" style="width:200px;height:28px"></div>
      <div><input id="company_name" placeholder="申报企业名称" value="星火科技有限公司" style="width:220px;height:28px"></div>
      <iframe srcdoc='{child_html.replace("'", "&apos;")}' style="width:320px;height:140px;border:1px solid #ccc;margin-top:12px"></iframe>
    </body></html>"""

    async def _run() -> None:
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1"})
        guard = DomainAllowlistGuard()
        async with AsyncBrowserPool(settings, guard) as pool:
            sess = await pool.acquire("task-ident", "builtin_range")
            try:
                await sess.page.set_content(main_html)
                boxes = await frame_store.detect_sensitive_boxes(sess.page)
                kinds_by_label = {b.label: b.kind for b in boxes if b.label}
                assert kinds_by_label.get("empty_pwd") == SensitiveRegionKind.PASSWORD
                assert kinds_by_label.get("id_in") == SensitiveRegionKind.ID_CARD
                assert kinds_by_label.get("bank_card_no") == SensitiveRegionKind.BANK_CARD
                assert kinds_by_label.get("api_secret_input") == SensitiveRegionKind.SECRET
                assert "company_name" not in kinds_by_label
                assert any(b.kind == SensitiveRegionKind.PHONE and b.source == "field_identity" for b in boxes)
                assert any(b.kind == SensitiveRegionKind.ID_CARD and b.source == "value_regex" and b.y > 100 for b in boxes)

                artifact = await frame_store.capture_and_save_page_frame(sess.page, "task-ident", step_index=1)
                assert Path(artifact.abs_path).is_file()
                assert len(artifact.masked_regions) >= 6
            finally:
                await pool.release(sess.session_id)

    asyncio.run(_run())


def test_reclaim_storage_ttl_and_fifo_quota_records_frame_reclaimed_in_chain(tmp_path: Path) -> None:
    frame_store = AuditFrameStore(base_dir=tmp_path / "frames")
    chain_store = AuditChainStore(db_path=tmp_path / "audit.db")
    try:
        raw_png = _make_high_contrast_png()
        now = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
        times = [
            ("f_expired", now - timedelta(days=35)),
            ("f_old1", now - timedelta(days=10)),
            ("f_old2", now - timedelta(days=5)),
            ("f_newest", now - timedelta(hours=1)),
        ]
        artifacts = []
        for fid, ts in times:
            art = frame_store.save_frame("task-reclaim", raw_png, frame_id=fid, captured_at=ts)
            artifacts.append(art)
            chain_store.append_event(
                task_id="task-reclaim",
                event_kind=AuditEventKind.FRAME_CAPTURED,
                frame_id=art.frame_id,
                frame_rel_path=art.rel_path,
                frame_sha256=art.sha256,
                created_at=ts,
            )

        newest_size = artifacts[-1].byte_size
        report = frame_store.reclaim_storage(
            chain_store=chain_store,
            now=now,
            retention_days=30,
            max_disk_bytes=newest_size + 32,
        )
        assert report.ttl_deleted == 1
        assert report.quota_deleted == 2
        assert report.deleted_files == 3
        assert report.unchained_reclaims == 0
        assert report.remaining_bytes == newest_size
        assert set(report.reclaimed_frame_ids) == {"f_expired", "f_old1", "f_old2"}
        assert not Path(artifacts[0].abs_path).exists()
        assert not Path(artifacts[1].abs_path).exists()
        assert not Path(artifacts[2].abs_path).exists()
        assert Path(artifacts[3].abs_path).exists()

        reclaim_entries = [
            e for e in chain_store.list_entries(task_id="task-reclaim")
            if e.event_kind == AuditEventKind.FRAME_RECLAIMED
        ]
        assert len(reclaim_entries) == 3
        assert chain_store.verify_chain().valid is True
    finally:
        chain_store.close()


def test_reclaim_storage_without_chain_store_fails_closed_unless_explicit(tmp_path: Path) -> None:
    frame_store = AuditFrameStore(base_dir=tmp_path / "frames")
    raw_png = _make_high_contrast_png()
    now = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
    a1 = frame_store.save_frame("task-fc", raw_png, frame_id="old1", captured_at=now - timedelta(days=40))
    a2 = frame_store.save_frame("task-fc", raw_png, frame_id="old2", captured_at=now - timedelta(days=41))

    with pytest.raises(AuditChainRequiredError):
        frame_store.reclaim_storage(chain_store=None, now=now, retention_days=30)

    assert Path(a1.abs_path).is_file()
    assert Path(a2.abs_path).is_file()

    report = frame_store.reclaim_storage(
        chain_store=None,
        now=now,
        retention_days=30,
        allow_unchained_delete=True,
    )
    assert report.deleted_files == 2
    assert report.unchained_reclaims == 2
    assert not Path(a1.abs_path).exists()


def test_bundle_detects_on_disk_reclaimed_missing_and_tampered_frame_bytes(tmp_path: Path) -> None:
    frame_store = AuditFrameStore(base_dir=tmp_path / "frames")
    chain_store = AuditChainStore(db_path=tmp_path / "audit.db")
    try:
        raw_png = _make_high_contrast_png()
        now = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
        specs = [
            ("f_ok", now - timedelta(hours=1)),
            ("f_tampered", now - timedelta(hours=2)),
            ("f_reclaimed", now - timedelta(days=40)),
            ("f_missing", now - timedelta(hours=3)),
        ]
        arts = {}
        for fid, ts in specs:
            art = frame_store.save_frame("task-bundle-01", raw_png, frame_id=fid, captured_at=ts)
            arts[fid] = art
            chain_store.append_event(
                task_id="task-bundle-01",
                event_kind=AuditEventKind.FRAME_CAPTURED,
                frame_id=art.frame_id,
                frame_rel_path=art.rel_path,
                frame_sha256=art.sha256,
                created_at=ts,
            )

        frame_store.reclaim_storage(chain_store=chain_store, now=now, retention_days=30)

        tamper_path = Path(arts["f_tampered"].abs_path)
        t_bytes = bytearray(tamper_path.read_bytes())
        t_bytes[-1] ^= 0xFF
        tamper_path.write_bytes(bytes(t_bytes))

        Path(arts["f_missing"].abs_path).unlink()

        bundle = chain_store.get_task_audit_bundle("task-bundle-01", frame_store=frame_store)
        assert bundle.chain_verification.valid is True
        by_id = {st.frame_id: st for st in bundle.frame_statuses}
        assert by_id["f_ok"].status == FrameStatusKind.ON_DISK
        assert by_id["f_ok"].actual_sha256 == by_id["f_ok"].recorded_sha256
        assert by_id["f_tampered"].status == FrameStatusKind.TAMPERED
        assert by_id["f_tampered"].actual_sha256 != by_id["f_tampered"].recorded_sha256
        assert by_id["f_reclaimed"].status == FrameStatusKind.RECLAIMED_BY_POLICY
        assert by_id["f_reclaimed"].reclaim_reason == ReclaimReason.TTL
        assert by_id["f_missing"].status == FrameStatusKind.MISSING_UNEXPLAINED
    finally:
        chain_store.close()


def test_sqlite_append_only_triggers_block_update_delete_and_survive_recreate(tmp_path: Path) -> None:
    chain_store = AuditChainStore(db_path=tmp_path / "audit.db")
    try:
        with chain_store.engine.connect() as conn:
            journal = conn.execute(text("PRAGMA journal_mode;")).scalar()
            busy = conn.execute(text("PRAGMA busy_timeout;")).scalar()
        assert str(journal).lower() == "wal"
        assert int(busy) == 5000

        chain_store.append_event(task_id="t1", event_kind=AuditEventKind.TASK_STARTED, payload={"a": 1})
        chain_store.append_event(task_id="t1", event_kind=AuditEventKind.TASK_COMPLETED, payload={"b": 2})

        with pytest.raises(IntegrityError, match="append-only"):
            with chain_store.engine.begin() as conn:
                conn.execute(text("UPDATE audit_chain_entries SET payload_json = '{}' WHERE seq = 1"))

        with pytest.raises(IntegrityError, match="append-only"):
            with chain_store.engine.begin() as conn:
                conn.execute(text("DELETE FROM audit_chain_entries WHERE seq = 1"))

        Base.metadata.drop_all(chain_store.engine)
        chain_store.recreate_schema()
        ensure_append_only_triggers(chain_store.engine)
        chain_store.append_event(task_id="t2", event_kind=AuditEventKind.TASK_STARTED, payload={"c": 3})

        with pytest.raises(IntegrityError, match="append-only"):
            with chain_store.engine.begin() as conn:
                conn.execute(text("UPDATE audit_chain_entries SET task_id = 'hacked' WHERE seq = 1"))

        with pytest.raises(IntegrityError, match="append-only"):
            with chain_store.engine.begin() as conn:
                conn.execute(text("DELETE FROM audit_chain_entries WHERE seq = 1"))
    finally:
        chain_store.close()


def test_verify_chain_detects_row_tamper_and_middle_deletion(tmp_path: Path) -> None:
    db1 = tmp_path / "tamper.db"
    s1 = AuditChainStore(db_path=db1)
    try:
        for idx in range(4):
            s1.append_event(task_id="task-tamper", step_index=idx, event_kind=AuditEventKind.ACTION_EXECUTED)
        assert s1.verify_chain().valid is True

        raw_conn = sqlite3.connect(db1)
        try:
            raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_chain_no_update")
            raw_conn.execute("UPDATE audit_chain_entries SET payload_json = '{\"tamper\":true}' WHERE seq = 2")
            raw_conn.commit()
        finally:
            raw_conn.close()

        rep1 = s1.verify_chain()
        assert rep1.valid is False
        assert rep1.first_broken_seq == 2
    finally:
        s1.close()

    db2 = tmp_path / "delete.db"
    s2 = AuditChainStore(db_path=db2)
    try:
        for idx in range(4):
            s2.append_event(task_id="task-del", step_index=idx, event_kind=AuditEventKind.ACTION_EXECUTED)

        raw_conn2 = sqlite3.connect(db2)
        try:
            raw_conn2.execute("DROP TRIGGER IF EXISTS trg_audit_chain_no_delete")
            raw_conn2.execute("DELETE FROM audit_chain_entries WHERE seq = 2")
            raw_conn2.commit()
        finally:
            raw_conn2.close()

        rep2 = s2.verify_chain()
        assert rep2.valid is False
        assert rep2.first_broken_seq == 2
    finally:
        s2.close()


def test_concurrent_multithread_append_serializes_without_hash_chain_fork(tmp_path: Path) -> None:
    chain_store = AuditChainStore(db_path=tmp_path / "concurrent.db")
    try:
        def _worker(worker_idx: int) -> list[int]:
            seqs: list[int] = []
            for step in range(8):
                entry = chain_store.append_event(
                    task_id=f"task-w{worker_idx}",
                    step_index=step,
                    actor_id=f"worker-{worker_idx}",
                    event_kind=AuditEventKind.ACTION_EXECUTED,
                    payload={"worker": worker_idx, "step": step},
                )
                seqs.append(entry.seq)
            return seqs

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker, range(6)))

        all_seqs = sorted(seq for sub in results for seq in sub)
        assert all_seqs == list(range(1, 49))
        report = chain_store.verify_chain()
        assert report.valid is True
        assert report.total_entries == 48
    finally:
        chain_store.close()


def test_audit_chain_masks_pii_and_blocks_vault_forbidden_secrets(tmp_path: Path) -> None:
    db_path = tmp_path / "pii.db"
    chain_store = AuditChainStore(db_path=db_path)
    try:
        secret = RANGE_DEFAULT_PASSWORD
        entry = chain_store.append_event(
            task_id="task-pii",
            event_kind=AuditEventKind.ACTION_EXECUTED,
            target_url="http://127.0.0.1/portal?phone=13812345678",
            payload={
                "id_no": "11010519491231002X",
                "note": "银行卡号：6222021000012345678，手机13812345678",
                "password": "user_typed_inline_pass",
            },
        )
        assert "11010519491231002X" not in entry.payload_json
        assert "6222021000012345678" not in entry.payload_json
        assert "13812345678" not in entry.payload_json
        assert "13812345678" not in entry.target_url
        assert "user_typed_inline_pass" not in entry.payload_json
        assert "[REDACTED_SECRET]" in entry.payload_json
        assert chain_store.verify_chain().valid is True

        with pytest.raises(SecretLeakBlockedError):
            chain_store.append_event(
                task_id="task-pii",
                event_kind=AuditEventKind.ACTION_EXECUTED,
                payload={"leaked": f"pwd={secret}"},
                forbidden_secrets=(secret,),
            )

        with pytest.raises(SecretLeakBlockedError):
            chain_store.append_event(
                task_id="task-pii",
                event_kind=AuditEventKind.ACTION_EXECUTED,
                target_url=f"http://127.0.0.1/login?p={secret}",
                forbidden_secrets=(secret,),
            )

        assert chain_store.verify_chain().total_entries == 1
    finally:
        chain_store.close()


def test_e2e_range_chromium_audit_capture_and_full_task_bundle_verification(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    frame_store = AuditFrameStore(base_dir=tmp_path / "frames")
    chain_store = AuditChainStore(db_path=tmp_path / "audit.db")

    async def _run() -> None:
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1"})
        guard = DomainAllowlistGuard()
        try:
            with RangeServer(host="127.0.0.1", port=0, require_captcha=False, state=RangeStateStore()) as srv:
                async with AsyncBrowserPool(settings, guard) as pool:
                    task_id = "task-e2e-w07"
                    sess = await pool.acquire(task_id, "builtin_range")
                    try:
                        login_url = f"{srv.base_url}/login"
                        await sess.goto(login_url)
                        await sess.page.fill("#username", RANGE_DEFAULT_USERNAME)
                        await sess.page.fill("#password", RANGE_DEFAULT_PASSWORD)

                        art1 = await frame_store.capture_and_save_page_frame(
                            sess.page,
                            task_id,
                            step_index=1,
                            frame_id="step1_login",
                        )
                        assert any(b.kind == SensitiveRegionKind.PASSWORD for b in art1.masked_regions)
                        assert Path(art1.abs_path).read_bytes()[:4] == b"RIFF"
                        real_snap = await AXTreeExtractor().extract(sess.page)
                        snap_boxes = await frame_store.detect_sensitive_boxes(
                            sess.page,
                            snapshot=real_snap,
                        )
                        assert any(b.kind == SensitiveRegionKind.PASSWORD for b in snap_boxes)

                        chain_store.append_event(
                            task_id=task_id,
                            step_index=0,
                            event_kind=AuditEventKind.TASK_STARTED,
                            target_url=login_url,
                            payload={"note": "启动登录核验"},
                            forbidden_secrets=(RANGE_DEFAULT_PASSWORD,),
                        )
                        chain_store.append_event(
                            task_id=task_id,
                            step_index=1,
                            event_kind=AuditEventKind.FRAME_CAPTURED,
                            target_url=login_url,
                            payload={"masked_count": len(art1.masked_regions)},
                            frame_id=art1.frame_id,
                            frame_rel_path=art1.rel_path,
                            frame_sha256=art1.sha256,
                            forbidden_secrets=(RANGE_DEFAULT_PASSWORD,),
                        )
                        chain_store.append_event(
                            task_id=task_id,
                            step_index=2,
                            event_kind=AuditEventKind.TASK_COMPLETED,
                            target_url=login_url,
                            payload={"status": "done"},
                            forbidden_secrets=(RANGE_DEFAULT_PASSWORD,),
                        )

                        bundle = chain_store.get_task_audit_bundle(task_id, frame_store=frame_store)
                        assert bundle.chain_verification.valid is True
                        assert len(bundle.entries) == 3
                        assert len(bundle.frame_statuses) == 1
                        assert bundle.frame_statuses[0].status == FrameStatusKind.ON_DISK
                        assert all(RANGE_DEFAULT_PASSWORD not in e.payload_json for e in bundle.entries)
                    finally:
                        await pool.release(sess.session_id)
        finally:
            chain_store.close()

    asyncio.run(_run())


def test_detect_sensitive_boxes_with_ax_snapshot_masks_fields_and_values(tmp_path: Path) -> None:
    store = AuditFrameStore(base_dir=tmp_path / "frames")

    id_node = AXNode(
        element_id=1,
        role="textbox",
        name="身份证号",
        tag_name="input",
        value=None,
        placeholder="请输入18位身份证号",
        testid="id_card_input",
        bbox=BoundingBox(x=40, y=40, width=220, height=36),
    )
    phone_node = AXNode(
        element_id=2,
        role="textbox",
        name="备注信息",
        tag_name="input",
        value="联系人 13812345678",
        testid="remark_note",
        bbox=BoundingBox(x=40, y=110, width=220, height=36),
    )
    zero_area_node = AXNode(
        element_id=3,
        role="textbox",
        name="密码",
        tag_name="input",
        testid="hidden_pwd",
        bbox=BoundingBox(x=40, y=200, width=0, height=0),
    )
    no_bbox_node = AXNode(
        element_id=4,
        role="textbox",
        name="银行卡号",
        tag_name="input",
        testid="no_bbox_bank",
        bbox=None,
    )
    snapshot = AXSnapshot(
        url="https://example.invalid/form",
        title="申报表",
        viewport_width=640,
        viewport_height=400,
        nodes=(id_node, phone_node, zero_area_node, no_bbox_node),
        compact_text="",
        dom_hash="snap_w07_fix",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=4,
    )

    dummy_page = SimpleNamespace(main_frame=None, frames=())
    boxes = asyncio.run(store.detect_sensitive_boxes(dummy_page, snapshot=snapshot))
    assert len(boxes) == 2
    assert any(
        b.kind == SensitiveRegionKind.ID_CARD
        and b.source == "field_identity"
        and b.label == "id_card_input"
        for b in boxes
    )
    assert any(
        b.kind == SensitiveRegionKind.PHONE
        and b.source == "value_regex"
        and b.label == "remark_note"
        for b in boxes
    )
    assert not any(b.label in {"hidden_pwd", "no_bbox_bank"} for b in boxes)

    canvas = Image.new("RGB", (640, 400), color=(255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    draw.rectangle([(60, 48), (180, 68)], fill=(10, 20, 30))
    draw.rectangle([(60, 118), (180, 138)], fill=(15, 25, 35))
    raw_buf = BytesIO()
    canvas.save(raw_buf, format="PNG")

    masked_bytes, width, height, applied = store.mask_and_compress(raw_buf.getvalue(), boxes)
    assert (width, height) == (640, 400)
    assert len(applied) == 2

    with Image.open(BytesIO(masked_bytes)) as masked_img:
        rgb_masked = masked_img.convert("RGB")
        # 原始区域内部中心含深色像素（min <= 35），经 radius >= 8 高斯模糊扩散白底后最小值显著抬升
        id_stat = ImageStat.Stat(rgb_masked.crop((60, 48, 180, 68)))
        phone_stat = ImageStat.Stat(rgb_masked.crop((60, 118, 180, 138)))
        assert min(id_stat.extrema[0][0], id_stat.extrema[1][0], id_stat.extrema[2][0]) > 45
        assert min(phone_stat.extrema[0][0], phone_stat.extrema[1][0], phone_stat.extrema[2][0]) > 45


def test_w07_whitelist_utf8_lf_no_bom_no_print_and_interface_hygiene() -> None:
    w07_files = [
        "core/settings.py",
        ".env.example",
        "core/audit_models.py",
        "core/audit_frame_store.py",
        "core/audit_chain_store.py",
        "tests/test_w07_audit_frames_and_hash_chain.py",
        "docs/cards/W07-审计录像帧脱敏压缩_磁盘配额与哈希链存储卡.md",
        "INTERFACE.md",
        "HANDOVER.md",
    ]
    for rel in w07_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing W07 whitelist file: {rel}"
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        txt = raw.decode("utf-8")
        if rel.startswith("core/") and rel.endswith(".py"):
            assert not re.search(r"(?<![A-Za-z0-9_])print\s*\(", txt), f"Forbidden print() in core module {rel}"
        if rel.endswith(".md"):
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"

    iface_txt = (ROOT / "INTERFACE.md").read_text(encoding="utf-8")
    for required_sym in (
        "audit_frames_dir",
        "audit_db_path",
        "AuditEventKind",
        "FrameStatusKind",
        "SensitiveMaskBox",
        "AuditFrameArtifact",
        "DiskReclaimReport",
        "TaskAuditBundle",
        "AuditChainRequiredError",
        "compute_blur_radius",
        "AuditFrameStore",
        "ensure_append_only_triggers",
        "AuditChainStore",
    ):
        assert required_sym in iface_txt, f"Missing {required_sym!r} in INTERFACE.md"
