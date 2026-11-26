# HANDOVER · 行者（WebOperon）项目交接主文档

> 定位：跨会话接续与工程状态权威账本；每次完成一张任务卡后立即同步。

## 1. 项目定位与架构总览

- **项目名称**：行者 · WebOperon —— Web 自主执行 Agent
- **目录结构**：
  - `core/`：配置中心、脱敏护栏、双通道 LLM 网关与后续感知/执行/自愈/蒸馏内核
  - `backend/`：FastAPI 多租户服务、SSE 进度、WebSocket 操作直播与人工接管（W08 起建设）
  - `range/`：内置高仿真自动化测试靶场（W02 起建设）
  - `frontend/`：Vue 3 深色工业「任务下发 + 操作直播 + 人工放行」三画面驾驶舱（W09 起建设）
  - `config/`：`models.yaml` 等模型与白名单配置
  - `docs/cards/`：`00-全量串行任务卡总览与里程碑依赖.md` 与 `W01~W14` 任务卡
  - `tests/`：纯离线自动化回归测试套件

## 2. 当前基线（截至 W05 验收）

- **开发阶段**：已完成 `W01`（`d6cdb56`）、`W02`（`ac6170e`）、`W03`（`2cd2624`）、`W04`（`f71bc47`）、命名规范同步（`4e1b989`）与 `W05`（已验收待用户确认 commit），下一步待起草 **`W06`（LLM-First 任务规划、报错回灌自愈与三档降级熔断卡）**。
- **已实现模块**：
  - `W01`：工程骨架、新项目 `AGENTS.md`、`INTERFACE.md`、`HANDOVER.md`、`README.md`、`config/models.yaml`、`core/settings.py`、`core/privacy_sanitizer.py`、`core/llm_gateway.py`；
  - `W02`：双轨域名白名单硬门禁（`config/domain_allowlist.yaml` + `core/domain_allowlist.py`）、全离线高仿真测试靶场与本地可编程服务（`range/mock_portal.py` + `range/server.py`）；
  - `W03`：异步隔离 Playwright 浏览器池（`core/browser_pool.py`）、按字段分行加密凭证保险柜（`core/credential_vault.py`）与内存盲填注入器（`core/blind_injector.py`）；
  - `W04`：CDP 无障碍树全框架抽取与 4 类唤醒门控（`core/perception_models.py` + `core/axtree_extractor.py`，显式声明仅支持 Chromium）、离线 Pillow SoM 与 `+120px` ROI 局部裁剪（`core/som_vision.py`）、24 图真 Chromium VLM 选型套件与 CLI（`core/vlm_benchmark.py` + `scripts/run_vlm_benchmark.py`，统一 `temperature=0.0`）；
  - `W05`：运营侧确定性安全策略（`config/safety_policy.yaml`）、不可变执行契约（`core/executor_models.py`）、目标网页 DOM `Decimal`（`0.01` 元）反读对账引擎（`core/decimal_reconciler.py`）、代码层不可绕过安全闸门与一次性 HMAC-SHA256 审批签章（`core/safety_gate.py`，含 `AUTH/BUSINESS` 阶段锚定、单向只升不降、CAPTCHA 三态与点击后 `HIGH_RISK_VIOLATION` 补偿控制）及全量 9 动作底层执行器（`core/action_executor.py`）。
- **最新验收基线**：`test_w01_settings_and_gateway.py`（11 项）+ `test_w02_range_and_allowlist.py`（17 项）+ `test_w03_browser_pool_and_vault.py`（8 项）+ `test_w04_perception_and_vlm_benchmark.py`（8 项）+ `test_w05_executor_and_safety_gate.py`（12 项，含真 Chromium 盲填登录/非标下拉/`Decimal` 反读/L3 审批回执及两类页面伪装红队测试）全量实跑 **56 passed, 0 skipped, 0 failed**，全部 W05 11 文件通过 UTF-8 无 BOM + LF 与 `AGENTS.md` 红线机检。

## 3. 里程碑依赖路线（不定工期、不砍功能）

- **M1（`W01 ~ W07`）**：核心内核闭环 + 内置高仿真靶场全自动机检全绿
- **M2（`W01 ~ W12`）**：**可对外实机演示、可报价销售**（含自家标书后台实弹演示与 4C8G 起步 1～2 并发可配容器化交付）
- **M3（`W01 ~ W14`）**：全量企业级安全封板（红队对抗、夜间批量调度与审计导出）

## 4. 冷启动口令

> 「先读取 AGENTS.md 和 HANDOVER.md，然后读 docs/cards/ 里最新一张卡，汇报理解后等我派活。」
