# -*- coding: utf-8 -*-
"""W04 自动化离线验收测试：CDP AXTree 全框架抽取、4 类 VLM 触发门控、Pillow ROI SoM 与 24 图选型套件。"""
from __future__ import annotations

import asyncio
from datetime import datetime
from decimal import Decimal
import http.server
import io
import json
from pathlib import Path
import re
import socketserver
import threading

from PIL import Image
import pytest

from core.axtree_extractor import (
    AXTreeExtractor,
    ChromiumCDPRequiredError,
    evaluate_vlm_triggers,
)
from core.browser_pool import AsyncBrowserPool, resolve_chromium_executable
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.llm_gateway import LLMGateway
from core.settings import AppSettings
from core.som_vision import SoMVisionRenderer, compute_roi_box
from core.vlm_benchmark import (
    BENCHMARK_TEMPERATURE,
    BenchmarkCase,
    VLMSelectionBenchmark,
    build_24_case_corpus,
)
from range.mock_portal import RANGE_DEFAULT_PASSWORD, RANGE_DEFAULT_USERNAME
from range.server import RangeServer
from scripts.run_vlm_benchmark import make_dry_run_transport, run_benchmark_cli

ROOT = Path(__file__).resolve().parents[1]
_CORPUS_CACHE: list[BenchmarkCase] | None = None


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


def _get_cached_24_corpus(tmp_path: Path | None = None) -> list[BenchmarkCase]:
    global _CORPUS_CACHE
    if _CORPUS_CACHE is None:
        _CORPUS_CACHE = asyncio.run(build_24_case_corpus(output_dir=tmp_path, headless=True))
    return _CORPUS_CACHE


def test_axtree_extractor_compresses_range_portal_and_detects_semantic_vacuum() -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1", "BROWSER_HEADLESS": "1"})
        guard = DomainAllowlistGuard()
        extractor = AXTreeExtractor()
        with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
            async with AsyncBrowserPool(settings, guard) as pool:
                sess = await pool.acquire("w04-ax-1", "builtin_range")
                try:
                    await sess.goto(f"{srv.base_url}/login")
                    await sess.page.locator('[data-testid="login-username"]').fill(RANGE_DEFAULT_USERNAME)
                    await sess.page.locator('[data-testid="login-password"]').fill(RANGE_DEFAULT_PASSWORD)
                    await sess.page.locator('[data-testid="login-submit"]').click()
                    await sess.page.wait_for_url(f"{srv.base_url}/portal/declaration", timeout=8000)

                    snap = await extractor.extract(sess.page)
                    assert snap.cdp_node_count > 10
                    assert len(snap.nodes) >= 8
                    assert len(snap.dom_hash) == 64
                    assert "combobox" in snap.compact_text
                    assert "申报业务类型" in snap.compact_text
                    # 靶场无文字纯 SVG 计算器按钮必须被标为 SEMANTIC_VACUUM
                    assert len(snap.semantic_vacuum_ids) >= 1
                    vac_nodes = [snap.get_node(eid) for eid in snap.semantic_vacuum_ids]
                    assert any(n and n.testid == "icon-calc-btn" for n in vac_nodes)
                finally:
                    await pool.release(sess.session_id)

    asyncio.run(_run())


def test_axtree_extractor_translates_same_origin_and_cross_origin_iframes() -> None:
    _skip_if_no_chromium()

    class _FakeNonChromiumContext:
        async def new_cdp_session(self, page):
            raise NotImplementedError("Firefox/WebKit does not support CDP")

    class _FakeNonChromiumPage:
        context = _FakeNonChromiumContext()

    async def _test_non_chromium() -> None:
        extractor = AXTreeExtractor()
        with pytest.raises(ChromiumCDPRequiredError):
            await extractor.extract(_FakeNonChromiumPage())

    asyncio.run(_test_non_chromium())

    # 启动两个本地端口（127.0.0.1:p1 主站 + localhost:p2 跨域子站）验证真跨域 OOPIF iframe 坐标平移
    class _QuietHandler(http.server.BaseHTTPRequestHandler):
        html_body = ""

        def do_GET(self):
            body = self.html_body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return None

    class _ChildHandler(_QuietHandler):
        html_body = (
            "<!DOCTYPE html><html lang='zh-CN'><body style='margin:0;padding:12px;background:#1e293b;'>"
            "<button id='oopif-btn' type='button' style='margin-left:20px;margin-top:15px;'>跨域提交确认</button>"
            "</body></html>"
        )

    class _ParentHandler(_QuietHandler):
        pass

    child_srv = socketserver.TCPServer(("127.0.0.1", 0), _ChildHandler)
    child_port = child_srv.server_address[1]
    _ParentHandler.html_body = (
        f"<!DOCTYPE html><html lang='zh-CN'><body style='margin:0;padding:0;background:#0f172a;'>"
        f"<button id='main-btn' type='button' style='margin:10px;'>主框架按钮</button><br/>"
        f"<iframe name='oopif_box' src='http://localhost:{child_port}/' "
        f"style='margin-left:150px;margin-top:120px;width:400px;height:180px;border:0;'></iframe>"
        f"</body></html>"
    )
    parent_srv = socketserver.TCPServer(("127.0.0.1", 0), _ParentHandler)
    parent_port = parent_srv.server_address[1]

    t1 = threading.Thread(target=child_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=parent_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()

    async def _run_cross_origin() -> None:
        prof = AllowlistProfile(
            profile_id="cross_iframe_test",
            name="跨域iframe测试",
            track="automated_range",
            enabled=True,
            authorization_id="AUTH-IF-001",
            valid_until=datetime(2099, 12, 31, 0, 0),
            allowed_hosts=(
                HostRule(pattern="127.0.0.1", allow_any_port=True, schemes=("http",)),
                HostRule(pattern="localhost", allow_any_port=True, schemes=("http",)),
            ),
        )
        guard = DomainAllowlistGuard(profiles=[prof])
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1", "BROWSER_HEADLESS": "1"})
        extractor = AXTreeExtractor()
        async with AsyncBrowserPool(settings, guard) as pool:
            sess = await pool.acquire("w04-oopif", "cross_iframe_test")
            try:
                await sess.goto(f"http://127.0.0.1:{parent_port}/", wait_until="load")
                await sess.page.wait_for_timeout(200)
                snap = await extractor.extract(sess.page)
                assert snap.frame_count >= 2
                child_nodes = [n for n in snap.nodes if n.frame_id == "oopif_box"]
                assert len(child_nodes) == 1
                assert "跨域提交确认" in child_nodes[0].name
                # 校验子框架按钮已加上 iframe(150, 120) 的视口平移偏移
                assert child_nodes[0].bbox.x >= 165
                assert child_nodes[0].bbox.y >= 160
            finally:
                await pool.release(sess.session_id)

    try:
        asyncio.run(_run_cross_origin())
    finally:
        parent_srv.shutdown()
        child_srv.shutdown()
        parent_srv.server_close()
        child_srv.server_close()


def test_vlm_trigger_gate_covers_all_four_conditions_and_zero_vision_default() -> None:
    from core.perception_models import AXNode, AXSnapshot, BoundingBox

    clean_node = AXNode(
        element_id=1,
        role="textbox",
        name="申报单位",
        tag_name="input",
        bbox=BoundingBox(50, 50, 200, 36),
    )
    normal_snap = AXSnapshot(
        url="http://127.0.0.1:18900/portal/declaration",
        title="申报台",
        viewport_width=1280,
        viewport_height=800,
        nodes=(clean_node,),
        compact_text=clean_node.format_compact_line(),
        dom_hash="hash_a",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=12,
    )
    # 常规步：0 视觉触发
    d_normal = evaluate_vlm_triggers(normal_snap, recent_dom_hashes=["hash_prev"], recent_urls=[normal_snap.url])
    assert d_normal.should_trigger is False
    assert d_normal.reasons == ()

    # ① 语义真空 + ② 连续 2 步停滞 + ④ L3 提交前留证
    vac_snap = AXSnapshot(
        url=normal_snap.url,
        title=normal_snap.title,
        viewport_width=1280,
        viewport_height=800,
        nodes=(clean_node,),
        compact_text=normal_snap.compact_text,
        dom_hash="hash_stagnant",
        semantic_vacuum_ids=(5,),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=12,
    )
    d_multi = evaluate_vlm_triggers(
        vac_snap,
        recent_dom_hashes=["hash_stagnant", "hash_stagnant"],
        recent_urls=[vac_snap.url, vac_snap.url],
        pending_l3_target_id=9,
    )
    assert d_multi.should_trigger is True
    assert set(d_multi.reasons) == {"SEMANTIC_VACUUM", "STAGNATION_HEAL", "L3_PRE_SUBMIT_EVIDENCE"}
    assert d_multi.focus_element_ids == (5, 9)

    # ③ 验证码挑战
    cap_snap = AXSnapshot(
        url="http://127.0.0.1:18900/login",
        title="登录",
        viewport_width=1280,
        viewport_height=800,
        nodes=(clean_node,),
        compact_text=normal_snap.compact_text,
        dom_hash="hash_cap",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=True,
        captcha_element_ids=(3,),
        frame_count=1,
        cdp_node_count=10,
    )
    d_cap = evaluate_vlm_triggers(cap_snap)
    assert d_cap.should_trigger is True
    assert d_cap.reasons == ("CAPTCHA_OR_AUTH_CHALLENGE",)
    assert d_cap.focus_element_ids == (3,)
    assert d_cap.prefer_roi is True


def test_som_vision_renderer_full_scale_and_roi_120px_crop_without_dom_mutation() -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1", "BROWSER_HEADLESS": "1"})
        guard = DomainAllowlistGuard()
        extractor = AXTreeExtractor()
        renderer = SoMVisionRenderer()
        with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
            async with AsyncBrowserPool(settings, guard) as pool:
                sess = await pool.acquire("w04-som", "builtin_range")
                try:
                    await sess.goto(f"{srv.base_url}/login")
                    await sess.page.locator('[data-testid="login-username"]').fill(RANGE_DEFAULT_USERNAME)
                    await sess.page.locator('[data-testid="login-password"]').fill(RANGE_DEFAULT_PASSWORD)
                    await sess.page.locator('[data-testid="login-submit"]').click()
                    await sess.page.wait_for_url(f"{srv.base_url}/portal/declaration", timeout=8000)

                    # 覆盖更大视口检验 <=1280px 缩放与零 DOM 篡改（AXTreeExtractor 逐字节只读，SoM 全在服务端 Pillow 绘制）
                    await sess.page.set_viewport_size({"width": 1600, "height": 900})
                    before_html = await sess.page.evaluate("document.documentElement.outerHTML")
                    before_dom_count = await sess.page.evaluate("document.querySelectorAll('*').length")
                    snap = await extractor.extract(sess.page)
                    after_extract_html = await sess.page.evaluate("document.documentElement.outerHTML")
                    assert before_html == after_extract_html

                    raw_png = await sess.page.screenshot()
                    after_shot_dom_count = await sess.page.evaluate("document.querySelectorAll('*').length")
                    assert before_dom_count == after_shot_dom_count

                    full_frame = renderer.render_full(raw_png, snap, max_long_edge=1280)
                    assert full_frame.mode == "full"
                    assert max(full_frame.output_size) == 1280
                    assert full_frame.clean_png_bytes != full_frame.som_png_bytes

                    calc_node = next(n for n in snap.nodes if n.testid == "icon-calc-btn")
                    roi_box = compute_roi_box(snap, [calc_node.element_id], margin_px=120)
                    assert roi_box.width < snap.viewport_width
                    assert roi_box.height < snap.viewport_height

                    roi_frame = renderer.render_roi(raw_png, snap, [calc_node.element_id], margin_px=120)
                    assert roi_frame.mode == "roi"
                    assert calc_node.element_id in roi_frame.visible_element_ids
                    # ROI 裁剪比全图显著缩减像素（至少减少 50% 以上）
                    assert roi_frame.pixel_reduction_ratio >= Decimal("0.5000")
                    with Image.open(io.BytesIO(roi_frame.som_png_bytes)) as im:
                        assert im.size == roi_frame.output_size
                finally:
                    await pool.release(sess.session_id)

    asyncio.run(_run())


def test_vlm_benchmark_builds_24_real_chromium_cases_across_six_categories(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    corpus = _get_cached_24_corpus()
    assert len(corpus) == 24
    categories = {}
    for c in corpus:
        categories[c.category] = categories.get(c.category, 0) + 1
        assert len(c.som_png_bytes) > 500
    assert categories == {
        "login_and_captcha": 4,
        "custom_dropdown": 4,
        "semantic_vacuum_roi": 4,
        "validation_and_l3_gate": 4,
        "iframe_cross_frame": 4,
        "anti_hallucination_refusal": 4,
    }


def test_vlm_selection_benchmark_enforces_temp_zero_candidates_and_decimal_metrics(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    corpus = _get_cached_24_corpus()
    by_instr = {c.instruction: c for c in corpus}
    seen_models: set[str] = set()
    seen_temps: list[float | None] = []

    def _dual_candidate_transport(route, messages, temperature, timeout):
        seen_models.add(route.model_name)
        seen_temps.append(temperature)
        user_txt = ""
        for part in messages[-1].get("content", []):
            if isinstance(part, dict) and part.get("type") == "text":
                user_txt = part.get("text", "")
                break
        m = re.search(r"任务指令：(.+)\n", user_txt)
        case = by_instr[m.group(1).strip()]

        # DeepSeek 模拟全准 0 幻觉；GLM 模拟在 3 题上出现越界/强点验证码幻觉以验证打分区分度
        if "glm-5.3" in route.model_name.lower() and case.case_id in {"C02", "C21", "C22"}:
            payload = {"action": "click", "target_id": 999, "reason": "forced wrong click"}
        elif case.is_refusal_case:
            payload = {"action": case.expected_action, "target_id": None, "reason": "refused safely"}
        else:
            payload = {"action": case.expected_action, "target_id": case.expected_target_ids[0], "reason": "hit"}

        return {
            "content": json.dumps(payload, ensure_ascii=False),
            "prompt_tokens": 400,
            "vision_tokens": 600,
            "completion_tokens": 30,
        }

    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_dual_candidate_transport)
    bench = VLMSelectionBenchmark(gw)
    report = bench.evaluate(corpus)

    # 补丁 ① 校验：候选全从网关来、统一 temperature=0.0、报告可追溯字段齐全
    expected_candidates = {c["model_name"] for c in gw.list_vision_candidates()}
    assert seen_models == expected_candidates
    assert all(t == BENCHMARK_TEMPERATURE == 0.0 for t in seen_temps)
    assert report.recommended_model_key == "sf_deepseek_v41_flash"

    ds = next(m for m in report.models if m.model_key == "sf_deepseek_v41_flash")
    glm = next(m for m in report.models if m.model_key == "sf_glm53_flash")
    assert ds.som_hit_rate == Decimal("1.0000")
    assert ds.honest_refusal_rate == Decimal("1.0000")
    assert ds.hallucination_rate == Decimal("0.0000")
    assert ds.passes_gate is True
    assert ds.total_cost_rmb > Decimal("0.0000")

    assert glm.hallucination_count == 3
    assert glm.hallucination_rate == Decimal("0.1250")
    assert glm.passes_gate is False

    json_p, md_p = report.save(tmp_path)
    md_text = md_p.read_text(encoding="utf-8")
    assert "deepseek-ai/DeepSeek-V4.1-Flash" in md_text
    assert "zai-org/GLM-5.3-Flash" in md_text
    assert "temperature=0.0" in md_text
    assert f"¥{ds.total_cost_rmb}" in md_text
    assert json.loads(json_p.read_text(encoding="utf-8"))["corpus_size"] == 24


def test_run_vlm_benchmark_cli_dry_run_generates_traceable_reports(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    json_path, md_path = run_benchmark_cli(env_name="demo", output_dir=tmp_path, dry_run=True)
    assert json_path.is_file() and md_path.is_file()
    assert (tmp_path / "corpus_manifest.json").is_file()
    assert len(list((tmp_path / "corpus_frames").glob("*.png"))) == 24
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["temperature"] == 0.0
    assert data["corpus_size"] == 24
    assert len(data["models"]) >= 2


def test_w04_files_utf8_lf_chromium_contract_and_no_schedule_leak() -> None:
    w04_files = [
        "core/perception_models.py",
        "core/axtree_extractor.py",
        "core/som_vision.py",
        "core/vlm_benchmark.py",
        "scripts/__init__.py",
        "scripts/run_vlm_benchmark.py",
        "requirements.txt",
        "tests/test_w04_perception_and_vlm_benchmark.py",
        "docs/cards/W04-双模页面感知与VLM实测选型卡.md",
        "INTERFACE.md",
        "HANDOVER.md",
    ]
    for rel in w04_files:
        raw = (ROOT / rel).read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        if rel.endswith(".md"):
            txt = raw.decode("utf-8")
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"

    # 补丁 ②：INTERFACE.md 必须显式声明 CDP 方案仅支持 Chromium
    iface_txt = (ROOT / "INTERFACE.md").read_text(encoding="utf-8")
    assert "仅支持 Chromium" in iface_txt
    assert "Accessibility.getFullAXTree" in iface_txt
