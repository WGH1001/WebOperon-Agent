# HANDOVER · 行者 WebOperon-Agent 项目交接主文档

> 定位：跨会话接续与工程状态权威账本；每次完成一张任务卡后立即同步。

## 1. 项目定位与架构总览

- **项目名称**：行者（WebOperon-Agent）—— 跨系统视觉自主执行数字员工平台
- **目录结构**：
  - `core/`：配置中心、脱敏护栏、双通道 LLM 网关与后续感知/执行/自愈/蒸馏内核
  - `backend/`：FastAPI 多租户服务、SSE 进度、WebSocket 操作直播与人工接管（W08 起建设）
  - `range/`：内置高仿真自动化测试靶场（W02 起建设）
  - `frontend/`：Vue 3 深色工业「任务下发 + 操作直播 + 人工放行」三画面驾驶舱（W09 起建设）
  - `config/`：`models.yaml` 等模型与白名单配置
  - `docs/cards/`：`00-全量串行任务卡总览与里程碑依赖.md` 与 `W01~W14` 任务卡
  - `tests/`：纯离线自动化回归测试套件

## 2. 当前基线（截至 W01 验收）

- **开发阶段**：已完成首卡 `W01` 代码实现、实测模型清单修正（硅基流动 `https://api.siliconflow.cn/v1` + 企业内网网关 `http://10.0.2.81:3000/v1`）、依赖版本精确钉死及离线机检验收，进入入库完成状态。
- **已实现模块**：
  - 工程骨架、新项目 `AGENTS.md`（LLM-First + 安全闸门唯一例外条款 + 6 产品零重叠声明 + 严禁使用未在网关/平台实测清单中出现的模型名红线）、`INTERFACE.md`、`HANDOVER.md`、`README.md`；
  - `config/models.yaml` + `core/settings.py`（低谷窗默认 `02:00-08:00`）+ `core/privacy_sanitizer.py` + `core/llm_gateway.py`。
- **最新验收基线**：`tests/test_w01_settings_and_gateway.py` 实跑 **11 passed, 0 skipped, 0 failed**，全套 19 个 W01 文件通过 UTF-8 无 BOM + LF 与 `AGENTS.md` 红线机检。

## 3. 里程碑依赖路线（不定工期、不砍功能）

- **M1（`W01 ~ W07`）**：核心内核闭环 + 内置高仿真靶场全自动机检全绿
- **M2（`W01 ~ W12`）**：**可对外实机演示、可报价销售**（含自家标书后台实弹演示与 4C8G 起步 1～2 并发可配容器化交付）
- **M3（`W01 ~ W14`）**：全量企业级安全封板（红队对抗、夜间批量调度与审计导出）

## 4. 冷启动口令

> 「先读取 AGENTS.md 和 HANDOVER.md，然后读 docs/cards/ 里最新一张卡，汇报理解后等我派活。」
