# -*- coding: utf-8 -*-
"""W23 · 品牌样式与Logo防炸弹、全局站内通知与四类触发器、数据字典与全站检索排序测试。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
import asyncio
import base64
import io
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _ephemeral_pw(tag: str = "Pw") -> str:
    return f"W23{tag}!{secrets.token_urlsafe(8)}aA1@"


def _make_settings(tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "scripts"),
            **extra,
        }
    )


def _create_app(tmp_path: Path, **extra: str):
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _login_hdr(client: TestClient, tenant_id: str, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _make_image_bytes(fmt: str, size: tuple[int, int] = (512, 512), color: tuple[int, ...] = (37, 99, 235)) -> bytes:
    buf = io.BytesIO()
    mode = "RGBA" if fmt == "PNG" else "RGB"
    im = Image.new(mode, size, color=color[: len(mode)])
    im.save(buf, format=fmt)
    return buf.getvalue()


def test_w23_01_branding_crud_logo_security_and_anonymous_login_options_fallback(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    adm_pw = _ephemeral_pw("Adm")
    op_pw = _ephemeral_pw("Op")
    b_pw = _ephemeral_pw("B")
    ctx.auth_store.ensure_tenant("tenant_a", name="租户A")
    ctx.auth_store.ensure_tenant("tenant_b", name="租户B")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="adm_a", password=adm_pw, role="ADMIN")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="op_a", password=op_pw, role="USER")
    ctx.auth_store.create_user(tenant_id="tenant_b", username="adm_b", password=b_pw, role="ADMIN")

    with TestClient(app) as client:
        adm_hdr = _login_hdr(client, "tenant_a", "adm_a", adm_pw)
        op_hdr = _login_hdr(client, "tenant_a", "op_a", op_pw)
        b_hdr = _login_hdr(client, "tenant_b", "adm_b", b_pw)

        # USER 不可写品牌配置或上传 Logo
        assert (
            client.put(
                "/api/v1/tenant/branding",
                headers=op_hdr,
                json={"brand_title": "非法修改"},
            ).status_code
            == 403
        )
        png_ok = _make_image_bytes("PNG", (512, 320))
        assert (
            client.post(
                "/api/v1/tenant/branding/logo",
                headers=op_hdr,
                files={"file": ("logo.png", png_ok, "image/png")},
            ).status_code
            == 403
        )

        # SVG 与伪造图像 bytes 必须拒绝 (400)
        svg_bytes = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
        r_svg = client.post(
            "/api/v1/tenant/branding/logo",
            headers=adm_hdr,
            files={"file": ("evil.svg", svg_bytes, "image/svg+xml")},
        )
        assert r_svg.status_code == 400

        r_fake = client.post(
            "/api/v1/tenant/branding/logo",
            headers=adm_hdr,
            files={"file": ("evil.png", b"not-a-real-image-header", "image/png")},
        )
        assert r_fake.status_code == 400

        # 超 512KB 拦截 (413)
        too_large = b"\x89PNG\r\n\x1a\n" + (b"0" * (512 * 1024 + 32))
        r_big = client.post(
            "/api/v1/tenant/branding/logo",
            headers=adm_hdr,
            files={"file": ("big.png", too_large, "image/png")},
        )
        assert r_big.status_code == 413

        # 解压炸弹拦截：体积仅约 25KB 但像素尺寸 5000x5000 超出 4096x4096 上限 -> 400
        bomb_png = _make_image_bytes("PNG", (5000, 5000), color=(255, 255, 255))
        assert len(bomb_png) < 512 * 1024
        r_bomb = client.post(
            "/api/v1/tenant/branding/logo",
            headers=adm_hdr,
            files={"file": ("bomb.png", bomb_png, "image/png")},
        )
        assert r_bomb.status_code == 400

        # JPEG 与 WebP 均自动重编码为 <=256x256 的纯净 PNG Data URL
        for fmt, mime, ext in [("JPEG", "image/jpeg", "jpg"), ("WEBP", "image/webp", "webp")]:
            img_bytes = _make_image_bytes(fmt, (600, 400))
            r_up = client.post(
                "/api/v1/tenant/branding/logo",
                headers=adm_hdr,
                files={"file": (f"brand.{ext}", img_bytes, mime)},
            )
            assert r_up.status_code == 200, r_up.text
            data_url = r_up.json()["brand_logo_data_url"]
            assert data_url.startswith("data:image/png;base64,")
            decoded_im = Image.open(io.BytesIO(base64.b64decode(data_url.split(",", 1)[1])))
            assert decoded_im.format == "PNG"
            assert decoded_im.width <= 256 and decoded_im.height <= 256

        # 更新主副标题与主题，并同步 login-options，同时保持租户隔离
        r_upd = client.put(
            "/api/v1/tenant/branding",
            headers=adm_hdr,
            json={
                "brand_title": "星辰智能执行平台",
                "brand_subtitle": "安全合规办公中枢",
                "brand_theme": "slate",
            },
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["brand_theme"] == "slate"

        r_op_read = client.get("/api/v1/tenant/branding", headers=op_hdr)
        assert r_op_read.status_code == 200
        assert r_op_read.json()["brand_title"] == "星辰智能执行平台"

        r_b_read = client.get("/api/v1/tenant/branding", headers=b_hdr)
        assert r_b_read.status_code == 200
        assert r_b_read.json()["brand_title"] == ""
        assert r_b_read.json()["brand_theme"] == "light"

        # 匿名 login-options 针对合法租户返回 branding，针对不存在租户静默回落默认品牌 (防枚举)
        r_opt_a = client.get("/api/v1/auth/login-options?tenant_id=tenant_a")
        assert r_opt_a.status_code == 200
        assert r_opt_a.json()["branding"]["brand_title"] == "星辰智能执行平台"
        assert r_opt_a.json()["branding"]["brand_theme"] == "slate"

        r_opt_none = client.get("/api/v1/auth/login-options?tenant_id=no_such_tenant_999")
        assert r_opt_none.status_code == 200
        assert r_opt_none.json()["branding"] == {
            "brand_title": "",
            "brand_subtitle": "",
            "brand_theme": "light",
        }

        # clear_logo 生效
        r_clr = client.put("/api/v1/tenant/branding", headers=adm_hdr, json={"clear_logo": True})
        assert r_clr.status_code == 200
        assert r_clr.json()["brand_logo_data_url"] is None


def test_w23_02_notifications_isolation_and_all_four_auto_triggers(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    adm_pw = _ephemeral_pw("Adm")
    op1_pw = _ephemeral_pw("Op1")
    op2_pw = _ephemeral_pw("Op2")
    b_pw = _ephemeral_pw("B")
    ctx.auth_store.ensure_tenant("tenant_a", name="租户A")
    ctx.auth_store.ensure_tenant("tenant_b", name="租户B")
    adm = ctx.auth_store.create_user(tenant_id="tenant_a", username="adm_a", password=adm_pw, role="ADMIN")
    op1 = ctx.auth_store.create_user(tenant_id="tenant_a", username="op1", password=op1_pw, role="USER")
    op2 = ctx.auth_store.create_user(tenant_id="tenant_a", username="op2", password=op2_pw, role="USER")
    adm_b = ctx.auth_store.create_user(tenant_id="tenant_b", username="adm_b", password=b_pw, role="ADMIN")

    with TestClient(app) as client:
        adm_hdr = _login_hdr(client, "tenant_a", "adm_a", adm_pw)
        op1_hdr = _login_hdr(client, "tenant_a", "op1", op1_pw)
        op2_hdr = _login_hdr(client, "tenant_a", "op2", op2_pw)
        b_hdr = _login_hdr(client, "tenant_b", "adm_b", b_pw)

        # 触发点 3：权限变更与密码重置（绝不含密码原文） + 策略开关变更
        new_reset_pw = _ephemeral_pw("Reset")
        assert (
            client.post(
                f"/api/v1/tenant/users/{op1.user_id}/reset-password",
                headers=adm_hdr,
                json={"new_password": new_reset_pw},
            ).status_code
            == 200
        )
        assert (
            client.patch(
                f"/api/v1/tenant/users/{op1.user_id}",
                headers=adm_hdr,
                json={"active": False},
            ).status_code
            == 200
        )
        assert (
            client.patch(
                f"/api/v1/tenant/users/{op1.user_id}",
                headers=adm_hdr,
                json={"active": True},
            ).status_code
            == 200
        )
        assert (
            client.patch(
                "/api/v1/tenant/policy",
                headers=adm_hdr,
                json={"allow_user_byok": False, "strict_admin_approval": True},
            ).status_code
            == 200
        )

        # 确认 op1 收到 permission 通知且无密码原文，且 op2 / adm_b 不能读/标记 op1 的通知
        r_op1_perm = client.get("/api/v1/notifications?category=permission", headers=op1_hdr)
        assert r_op1_perm.status_code == 200
        perm_items = r_op1_perm.json()["items"]
        assert len(perm_items) >= 3
        for item in perm_items:
            assert new_reset_pw not in item["content"]
            assert new_reset_pw not in item["title"]

        nid_op1 = perm_items[0]["notification_id"]
        assert client.post(f"/api/v1/notifications/{nid_op1}/read", headers=op2_hdr).status_code == 404
        assert client.post(f"/api/v1/notifications/{nid_op1}/read", headers=b_hdr).status_code == 404

        r_mark = client.post(f"/api/v1/notifications/{nid_op1}/read", headers=op1_hdr)
        assert r_mark.status_code == 200
        assert r_mark.json()["is_read"] is True

        # 触发点 1（任务态与秘密脱敏）：task_manager._notify_task_state_event
        leaked_secret = "VaultSecretSuperValue99"
        ctx.task_manager._notify_task_state_event(
            tenant_id="tenant_a",
            user_id=op1.user_id,
            task_id="task_w23_done",
            status_val="COMPLETED",
        )
        ctx.task_manager._notify_task_state_event(
            tenant_id="tenant_a",
            user_id=op1.user_id,
            task_id="task_w23_err",
            status_val="FAILED",
            error_message=f"error with {leaked_secret}",
            forbidden_secrets=(leaked_secret,),
        )
        r_op1_task = client.get("/api/v1/notifications?category=task", headers=op1_hdr)
        assert r_op1_task.status_code == 200
        task_items = r_op1_task.json()["items"]
        assert len(task_items) == 2
        assert any(leaked_secret not in it["content"] and "task_w23_err" in it["content"] for it in task_items)

        # 触发点 2（审批人资格排除规则验证）
        # 当前 strict_admin_approval=True：排除 initiator (op1)
        elig_strict = set(
            ctx.task_manager._eligible_approver_user_ids(
                tenant_id="tenant_a",
                initiator_id=op1.user_id,
                dual_review_required=False,
            )
        )
        assert op1.user_id not in elig_strict
        assert {adm.user_id, op2.user_id}.issubset(elig_strict)

        # 双人复核进入二审：同时排除 initiator (op1) 与一审人 (op2)
        elig_second = set(
            ctx.task_manager._eligible_approver_user_ids(
                tenant_id="tenant_a",
                initiator_id=op1.user_id,
                dual_review_required=True,
                exclude_user_ids=[op2.user_id],
            )
        )
        assert op1.user_id not in elig_second
        assert op2.user_id not in elig_second
        assert adm.user_id in elig_second

        # 宽松模式：strict=False 且单审 -> 包含 op1
        ctx.auth_store.update_tenant_policy("tenant_a", strict_admin_approval=False)
        elig_lenient = set(
            ctx.task_manager._eligible_approver_user_ids(
                tenant_id="tenant_a",
                initiator_id=op1.user_id,
                dual_review_required=False,
            )
        )
        assert op1.user_id in elig_lenient

        # 触发点 4：批量任务结束通知 + script_proposal_created 系统提案通知
        job = ctx.state_store.create_batch_job_with_items(
            batch_id="batch_w23_n1",
            tenant_id="tenant_a",
            created_by=op1.user_id,
            created_by_role="USER",
            title="报销批量处理",
            execution_mode="instruction",
            schedule_mode="immediate",
            initial_status="PENDING",
            profile_id="builtin_range",
            credential_id=None,
            script_id=None,
            script_version=None,
            tier="balanced",
            start_url="",
            source_filename="rows.csv",
            source_file_format="csv",
            source_encoding="utf-8",
            source_sha256="sha_n1",
            column_mapping={},
            instruction_template="",
            instruction_column="instruction",
            amount_columns=[],
            quantity_columns=[],
            max_cost_rmb=Decimal("10.0000"),
            items_specs=[
                {"item_id": "item_n1_1", "row_index": 1, "max_retries": 0, "row_payload_json": '{"instruction": "step 1"}'}
            ],
        )
        job_done = ctx.state_store.update_batch_job(job.batch_id, status="COMPLETED")
        ctx.batch_manager._notify_batch_status_best_effort(job_done, prev_status="RUNNING")

        cb = ctx.task_manager._build_audit_callback(
            tenant_id="tenant_a",
            task_id="task_prop_1",
            actor_role="USER",
            actor_id=op1.user_id,
            credential_id=None,
        )
        asyncio.run(
            cb(
                {
                    "event_type": "script_proposal_created",
                    "script_id": "tpl_prop_w23",
                    "script_version": 2,
                    "parent_version": 1,
                    "occurrence_count": 1,
                    "source_task_id": "task_prop_1",
                    "diff_count": 1,
                    "content_sha256": "abc123",
                }
            )
        )

        r_sys = client.get("/api/v1/notifications?category=system", headers=op1_hdr)
        assert r_sys.status_code == 200
        sys_titles = [it["title"] for it in r_sys.json()["items"]]
        assert "批量任务已全部完成" in sys_titles
        assert "操作模板更新提案待审核" in sys_titles

        # 跨租户 adm_b 看不到 tenant_a 任何通知
        assert client.get("/api/v1/notifications", headers=b_hdr).json()["total"] == 0

        # 一键全部已读
        r_read_all = client.post("/api/v1/notifications/read-all", headers=op1_hdr, json={})
        assert r_read_all.status_code == 200
        assert client.get("/api/v1/notifications?unread_only=true", headers=op1_hdr).json()["unread_count"] == 0


def test_w23_03_dictionaries_and_decoupled_routing_validation(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    adm_a_pw = _ephemeral_pw("AdmA")
    op_a_pw = _ephemeral_pw("OpA")
    adm_b_pw = _ephemeral_pw("AdmB")
    ctx.auth_store.ensure_tenant("tenant_a", name="租户A")
    ctx.auth_store.ensure_tenant("tenant_b", name="租户B")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="adm_a", password=adm_a_pw, role="ADMIN")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="op_a", password=op_a_pw, role="USER")
    ctx.auth_store.create_user(tenant_id="tenant_b", username="adm_b", password=adm_b_pw, role="ADMIN")

    # AuthStore 解耦特性：独立调用 AuthStore.create_user 不强依赖 StateStore 字典校验
    standalone = ctx.auth_store.create_user(
        tenant_id="tenant_a",
        username="standalone_u",
        password=_ephemeral_pw("St"),
        role="USER",
        department_code="unregistered_dept",
    )
    assert standalone.department_code == "unregistered_dept"

    with TestClient(app) as client:
        adm_a_hdr = _login_hdr(client, "tenant_a", "adm_a", adm_a_pw)
        op_a_hdr = _login_hdr(client, "tenant_a", "op_a", op_a_pw)
        adm_b_hdr = _login_hdr(client, "tenant_b", "adm_b", adm_b_pw)

        # USER 只读，写操作 403
        assert (
            client.post(
                "/api/v1/tenant/dictionaries",
                headers=op_a_hdr,
                json={"dict_type": "task_category", "code": "fin", "label": "财务"},
            ).status_code
            == 403
        )

        # ADMIN 创建 3 类字典
        d_dept = client.post(
            "/api/v1/tenant/dictionaries",
            headers=adm_a_hdr,
            json={"dict_type": "department", "code": "finance", "label": "财务部", "sort_order": 1},
        )
        assert d_dept.status_code == 201
        dept_id = d_dept.json()["dict_id"]

        d_pos = client.post(
            "/api/v1/tenant/dictionaries",
            headers=adm_a_hdr,
            json={"dict_type": "position", "code": "accountant", "label": "主办会计", "sort_order": 1},
        )
        assert d_pos.status_code == 201

        d_cat = client.post(
            "/api/v1/tenant/dictionaries",
            headers=adm_a_hdr,
            json={"dict_type": "task_category", "code": "reimburse", "label": "费用报销", "sort_order": 1},
        )
        assert d_cat.status_code == 201

        # 重复编码 409，非法编码 422，跨租户修改/启停 404
        assert (
            client.post(
                "/api/v1/tenant/dictionaries",
                headers=adm_a_hdr,
                json={"dict_type": "department", "code": "finance", "label": "重复"},
            ).status_code
            == 409
        )
        assert (
            client.post(
                "/api/v1/tenant/dictionaries",
                headers=adm_a_hdr,
                json={"dict_type": "department", "code": "invalid code!", "label": "非法"},
            ).status_code
            == 422
        )
        assert client.put(f"/api/v1/tenant/dictionaries/{dept_id}", headers=adm_b_hdr, json={"label": "越权"}).status_code == 404
        assert client.post(f"/api/v1/tenant/dictionaries/{dept_id}/toggle", headers=adm_b_hdr).status_code == 404

        # 租户 B 创建同 code 部门，不影响租户 A，但租户 A 不可使用租户 B 独有部门编码
        assert (
            client.post(
                "/api/v1/tenant/dictionaries",
                headers=adm_b_hdr,
                json={"dict_type": "department", "code": "only_b", "label": "B部门"},
            ).status_code
            == 201
        )

        # USER 可读本租户启用字典
        assert len(client.get("/api/v1/tenant/dictionaries?dict_type=department", headers=op_a_hdr).json()) == 1

        # 路由层校验用户建号/修改部门与职位
        assert (
            client.post(
                "/api/v1/tenant/users",
                headers=adm_a_hdr,
                json={
                    "username": "bad_u",
                    "password": _ephemeral_pw("Bad"),
                    "role": "USER",
                    "department_code": "only_b",
                },
            ).status_code
            == 400
        )
        r_good_u = client.post(
            "/api/v1/tenant/users",
            headers=adm_a_hdr,
            json={
                "username": "good_u",
                "password": _ephemeral_pw("Good"),
                "role": "USER",
                "department_code": "finance",
                "position_code": "accountant",
            },
        )
        assert r_good_u.status_code == 201
        assert r_good_u.json()["department_code"] == "finance"
        assert r_good_u.json()["position_code"] == "accountant"

        # 停用部门后再用于新建/更新报错 400
        assert client.post(f"/api/v1/tenant/dictionaries/{dept_id}/toggle", headers=adm_a_hdr).json()["enabled"] is False
        assert (
            client.patch(
                f"/api/v1/tenant/users/{r_good_u.json()['user_id']}",
                headers=adm_a_hdr,
                json={"department_code": "finance"},
            ).status_code
            == 400
        )

        # 任务下发校验 category_code
        r_bad_task = client.post(
            "/api/v1/tasks",
            headers=op_a_hdr,
            data={"instruction": "test", "profile_id": "builtin_range", "category_code": "nonexistent_cat"},
        )
        assert r_bad_task.status_code == 400


def test_w23_04_sitewide_search_filter_sort_and_decimal_cost_parity(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    adm_pw = _ephemeral_pw("Adm")
    op1_pw = _ephemeral_pw("Op1")
    op2_pw = _ephemeral_pw("Op2")
    b_pw = _ephemeral_pw("B")
    ctx.auth_store.ensure_tenant("tenant_a", name="租户A")
    ctx.auth_store.ensure_tenant("tenant_b", name="租户B")
    adm = ctx.auth_store.create_user(tenant_id="tenant_a", username="adm_a", password=adm_pw, role="ADMIN")
    op1 = ctx.auth_store.create_user(
        tenant_id="tenant_a", username="op1_fin", password=op1_pw, role="USER", department_code="finance"
    )
    op2 = ctx.auth_store.create_user(
        tenant_id="tenant_a", username="op2_hr", password=op2_pw, role="USER", department_code="hr"
    )
    ctx.auth_store.create_user(tenant_id="tenant_b", username="adm_b", password=b_pw, role="ADMIN")

    base_t = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    t1 = ctx.state_store.create_task(
        task_id="task_s_1",
        tenant_id="tenant_a",
        initiator_id=op1.user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="fast",
        instruction="报销单据录入",
        category_code="reimburse",
        now=base_t,
    )
    ctx.state_store.update_task(
        t1.task_id,
        status="COMPLETED",
        steps_used=12,
        total_tokens=900,
        total_cost_rmb=Decimal("9.0000"),
        now=base_t + timedelta(minutes=1),
    )

    t2 = ctx.state_store.create_task(
        task_id="task_s_2",
        tenant_id="tenant_a",
        initiator_id=op1.user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="precision",
        instruction="合同台账汇总",
        category_code="contract",
        now=base_t + timedelta(minutes=2),
    )
    ctx.state_store.update_task(
        t2.task_id,
        status="FAILED",
        steps_used=5,
        total_tokens=2000,
        total_cost_rmb=Decimal("10.0000"),
        now=base_t + timedelta(minutes=3),
    )

    t3 = ctx.state_store.create_task(
        task_id="task_s_3",
        tenant_id="tenant_a",
        initiator_id=op2.user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="机密任务其他人",
        category_code="reimburse",
        now=base_t + timedelta(minutes=4),
    )
    ctx.state_store.update_task(
        t3.task_id,
        status="COMPLETED",
        steps_used=2,
        total_tokens=100,
        total_cost_rmb=Decimal("1.2500"),
        now=base_t + timedelta(minutes=5),
    )

    ctx.state_store.create_batch_job_with_items(
        batch_id="batch_sort_a",
        tenant_id="tenant_a",
        created_by=op1.user_id,
        created_by_role="USER",
        title="月度发票",
        execution_mode="instruction",
        schedule_mode="immediate",
        initial_status="PENDING",
        profile_id="builtin_range",
        credential_id=None,
        script_id=None,
        script_version=None,
        tier="balanced",
        start_url="",
        source_filename="a.csv",
        source_file_format="csv",
        source_encoding="utf-8",
        source_sha256="sha_a",
        column_mapping={},
        instruction_template="",
        instruction_column="instruction",
        amount_columns=[],
        quantity_columns=[],
        max_cost_rmb=Decimal("10.0000"),
        items_specs=[
            {"item_id": "item_sa_1", "row_index": 1, "max_retries": 0, "row_payload_json": '{"instruction": "x"}'}
        ],
        now=base_t,
    )
    ctx.state_store.create_batch_job_with_items(
        batch_id="batch_sort_b",
        tenant_id="tenant_a",
        created_by=op2.user_id,
        created_by_role="USER",
        title="大批量采购",
        execution_mode="instruction",
        schedule_mode="immediate",
        initial_status="PENDING",
        profile_id="builtin_range",
        credential_id=None,
        script_id=None,
        script_version=None,
        tier="balanced",
        start_url="",
        source_filename="b.csv",
        source_file_format="csv",
        source_encoding="utf-8",
        source_sha256="sha_b",
        column_mapping={},
        instruction_template="",
        instruction_column="instruction",
        amount_columns=[],
        quantity_columns=[],
        max_cost_rmb=Decimal("10.0000"),
        items_specs=[
            {"item_id": "item_sb_1", "row_index": 1, "max_retries": 0, "row_payload_json": '{"instruction": "1"}'},
            {"item_id": "item_sb_2", "row_index": 2, "max_retries": 0, "row_payload_json": '{"instruction": "2"}'},
            {"item_id": "item_sb_3", "row_index": 3, "max_retries": 0, "row_payload_json": '{"instruction": "3"}'},
        ],
        now=base_t + timedelta(minutes=1),
    )

    # 写两租户审计链记录测试 q 过滤与严格隔离
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_a",
        task_id=t1.task_id,
        step_index=1,
        actor_role="USER",
        actor_id=op1.user_id,
        event_kind=AuditEventKind.TASK_COMPLETED,
        target_url="https://finance.local/reimburse",
        payload={"tag": "a_op1"},
    )
    ctx.audit_gateway.append_tenant_event(
        tenant_id="tenant_b",
        task_id="task_other_tenant",
        step_index=1,
        actor_role="ADMIN",
        actor_id="b_adm",
        event_kind=AuditEventKind.TASK_COMPLETED,
        target_url="https://finance.local/reimburse",
        payload={"tag": "b_secret"},
    )

    with TestClient(app) as client:
        adm_hdr = _login_hdr(client, "tenant_a", "adm_a", adm_pw)
        op1_hdr = _login_hdr(client, "tenant_a", "op1_fin", op1_pw)

        # Decimal cost sort (Python Decimal prevents '10.0000' < '9.0000')
        r_cost_asc = client.get(
            "/api/v1/tasks?scope=all&sort_by=total_cost_rmb&sort_order=asc",
            headers=adm_hdr,
        )
        assert r_cost_asc.status_code == 200
        assert [r["total_cost_rmb"] for r in r_cost_asc.json()] == ["1.2500", "9.0000", "10.0000"]

        # q + category + scope=own 隔离：op1 搜不到 op2 的 task_s_3
        r_own_q = client.get("/api/v1/tasks?q=机密", headers=op1_hdr)
        assert r_own_q.status_code == 200
        assert r_own_q.json() == []

        r_cat = client.get("/api/v1/tasks?scope=all&category_code=contract", headers=adm_hdr)
        assert [r["task_id"] for r in r_cat.json()] == [t2.task_id]

        # 批量查询与排序
        r_batches_rows = client.get(
            "/api/v1/batches?scope=all&sort_by=total_rows&sort_order=desc",
            headers=adm_hdr,
        )
        assert r_batches_rows.status_code == 200
        assert [b["batch_id"] for b in r_batches_rows.json()["items"]] == ["batch_sort_b", "batch_sort_a"]
        assert client.get("/api/v1/batches?scope=all&q=月度发票", headers=adm_hdr).json()["total"] == 1
        assert client.get("/api/v1/batches?q=大批量", headers=op1_hdr).json()["total"] == 0

        # 用户列表搜索、部门筛选与排序
        r_users_dept = client.get("/api/v1/tenant/users?department_code=finance", headers=adm_hdr)
        assert [u["username"] for u in r_users_dept.json()] == ["op1_fin"]
        r_users_sort = client.get("/api/v1/tenant/users?sort_by=username&sort_order=desc", headers=adm_hdr)
        assert [u["username"] for u in r_users_sort.json()] == ["op2_hr", "op1_fin", "adm_a"]

        # 审计时间轴 q 过滤严格在租户与 scope=own 之后
        r_aud = client.get("/api/v1/audit/timeline?q=reimburse&scope=all", headers=adm_hdr)
        assert r_aud.status_code == 200
        entries = r_aud.json()["entries"]
        assert len(entries) >= 1
        assert all(e["task_id"] != "task_other_tenant" for e in entries)
