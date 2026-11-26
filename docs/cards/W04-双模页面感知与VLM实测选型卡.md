# W04 · 双模页面感知（AXTree + ROI SoM）与 VLM 实测选型卡

> 状态：**已验收并入库（`pytest tests/ -q --tb=short` 实跑 `44 passed, 0 skipped, 0 failed`）** ｜ 前置依赖：**`W03`** ｜ 所属里程碑：**M1 / M2 / M3** ｜ 原则：**不定工期、不砍功能、一卡一验全绿后经用户确认方可 commit**

---

## 一、核心目标与两条补丁落地

1. **CDP 无障碍树全框架压缩抽取与 4 类唤醒门控（`core/perception_models.py` + `core/axtree_extractor.py`）**：
   - **补丁 ② 明确落盘**：基于 CDP `Accessibility.getFullAXTree` 联合 `page.frames` 与 `frame_element().bounding_box()` 视口平移提取主文档、同源 `iframe` 及跨域 OOPIF `iframe` 可交互元素统一编号 `[1]..[N]`；显式声明并锁定 **仅支持 Chromium 内核**（非 Chromium 页面抛出 `ChromiumCDPRequiredError`），与容器化浏览器农场锁定 Chromium 架构完全一致；
   - 计算确定性结构指纹 `dom_hash` 与紧凑单行语义快照；严格执行 4 类 VLM 按需触发条件（`SEMANTIC_VACUUM` 语义真空、`STAGNATION_HEAL` 连续停滞、`CAPTCHA_OR_AUTH_CHALLENGE` 验证码/滑块人工接管、`L3_PRE_SUBMIT_EVIDENCE` 不可逆提交前留证），常规步走 **0 视觉 Token** 纯文本主通道。
2. **纯 Python（`Pillow`）ROI 局部裁剪与离线 SoM 编号绘制（`core/som_vision.py`）**：
   - 严禁向目标网页注入 DOM 遮罩，所有标注均在服务端离线绘制，同时保留纯净原图与 SoM 标注图；
   - 全屏图长边压缩 `<= 1280px`；局部 ROI 模式以目标控件及局部父容器为锚点四周外扩 **`120px` 边距**并钳位至视口，保证像素大幅缩减同时编号 `[1]..[N]` 与 AXTree 100% 同源映射。
3. **24 图真 Chromium 渲染 VLM 选型评测套件（`core/vlm_benchmark.py` + `scripts/run_vlm_benchmark.py`）**：
   - **遵守 `AGENTS.md` 红线**：全部候选模型动态拉取自 `LLMGateway.list_vision_candidates()`，严禁硬编码未实测模型名；
   - **补丁 ① 明确落盘**：所有评测请求强制锁定 **`temperature=0.0`**，确保多次复现可对比；产出 JSON 与 Markdown 报告明确记录跑分时间（ISO-8601）、模型真实名称、`temperature=0.0`、三大指标（`som_hit_rate`、`hallucination_rate`、`honest_refusal_rate`）、`Decimal` 精确费用（`0.0001` 元精度）及复跑 CLI 命令；
   - 真 Chromium 实采 **24 样本（6 类 × 4 例）**：登录滑块/验证码、非标自定义下拉、无文字纯 SVG `+120px` ROI、红字校验与 L3 留证、同源/跨框 `iframe` 定位、禁用态/不存在目标/诱饵编号反幻觉拒答；同时支持 `--dry-run` 离线零 Token 验真与 `--live` 实弹横评。

---

## 二、文件白名单（W04 允许新增与改动清单，共 11 个文件）

- 新增核心源码：
  - `core/perception_models.py`
  - `core/axtree_extractor.py`
  - `core/som_vision.py`
  - `core/vlm_benchmark.py`
- 新增 CLI 入口：
  - `scripts/__init__.py`
  - `scripts/run_vlm_benchmark.py`
- 依赖、测试与同步文档：
  - `requirements.txt`（新增精确钉死 `Pillow==13.0.0`）
  - `tests/test_w04_perception_and_vlm_benchmark.py`
  - `docs/cards/W04-双模页面感知与VLM实测选型卡.md`
  - `INTERFACE.md`
  - `HANDOVER.md`

---

## 三、可机检验收标准

- `tests/test_w04_perception_and_vlm_benchmark.py` 8 项验收全绿（真 Chromium 测试含 `_skip_if_no_chromium()` 无浏览器环境诚实 skip 门禁，本机预装 Chromium 须 0 skipped 全实跑通过）；
- 全量 `pytest tests/ -q --tb=short` 全绿零失败零跳过；
- 全部 11 个 W04 文件通过 UTF-8 无 BOM + LF、`.md` 零工期泄露及 `INTERFACE.md` Chromium CDP 声明校验，`git status -s` 严格落在白名单内，待用户确认后一笔中文 commit。
