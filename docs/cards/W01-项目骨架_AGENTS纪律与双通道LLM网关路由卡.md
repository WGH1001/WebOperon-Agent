# W01 · 项目骨架、`AGENTS.md` 纪律与双通道 LLM 网关路由卡

> 状态：**已验收待入库（`pytest tests/ -q --tb=short` 实跑 `11 passed, 0 skipped, 0 failed`）** ｜ 前置依赖：**无（首卡）** ｜ 所属里程碑：**M1 / M2 / M3 基础底座** ｜ 原则：**不定工期、不砍功能、一卡一验全绿后经用户确认方可 commit**

---

## 一、核心目标

1. **建立独立洁净仓库骨架（`E:\agent\WebOperon-Agent`）**：
   - 搭建分层工程目录（`core/`、`backend/`、`range/`、`frontend/`、`config/`、`deploy/`、`scripts/`、`tests/`、`docs/cards/`），配置 `.gitignore`、`requirements.txt`、`pytest.ini` 与跨平台 UTF-8/LF 卫生规范；
   - 初始化冷启动三件套：`AGENTS.md`（核心红线与协作纪律）、`INTERFACE.md`（模块契约基线）、`HANDOVER.md`（活体交接基线）。
2. **编写新项目 `AGENTS.md`（首卡核心交付物）**：
   - **第一章·核心架构红线与唯一例外条款**必须明确写死三条铁律：
     1. **LLM-First 感知规划 + 确定性沙盒验证 + 报错回灌自愈**：页面语义理解、表单字段对齐、任务拆解与异常处理一律由大模型作为第一感知者（Structured Outputs / Tool Calling），禁止用脆硬正则表达式或易碎 XPath 替代语义理解；所有数值核算（`Decimal` 0.01 元）、DOM 回读、轨迹回放与 Schema 校验由确定性代码执行，校验不通过时将精确错误信息回灌模型上下文触发有界自我修正；
     2. **安全闸门唯一例外条款（Non-Bypassable Safety Gate）**：以下四项安全红线为“LLM-First”原则的**唯一硬例外**——大模型对其拥有**零裁决权**，永远由底层确定性执行代码强制锁死、不可通过任何 Prompt 或模型输出绕过：① **L3 不可逆高危动作物理拦截**（提交/支付/转账/删除/注销/发布等强制挂起 `PENDING_HUMAN_APPROVAL` 等待人类放行签名）；② **Domain Allowlist 域名白名单硬门禁**（严禁超域跳转）；③ **Credential Vault 凭证内存盲填**（凭证明文永不进 LLM Prompt、前端页面或日志）；④ **反机器人/验证码红线**（严禁破解或绕过 CAPTCHA/滑块/短信/人脸核验，遇到强制挂起 `WAITING_HUMAN_TAKEOVER` 交人工接管）；
     3. **与 6 个已有产品的零重叠边界声明**：显式声明与团队既有/在研 6 款产品（`合同风险审查智能体`、`财务分析智能体`、`采购辅助智能体`、`标书合规智能体`、`企业政策资质预审助手`、`AI 录音设备 Agent`）的 0% 功能重叠红线；
   - **第二～五章**完整沿用全站验收与协作纪律：一卡一验全绿入库、验收靠实测不靠汇报、产出物入盘机检、状态断言必实数、每笔 commit 必须经用户最终确认、不定工期不砍功能、并发与硬件资源配置参数化（1～2 并发 4C8G 起步不写死）。
3. **落地双通道 LLM 网关与成本路由底座（`config/models.yaml` + `core/privacy_sanitizer.py` + `core/llm_gateway.py`）**：
   - **真实模型清单与防编造红线**：采用硅基流动（`https://api.siliconflow.cn/v1`：`zai-org/GLM-5.3-Flash`、`deepseek-ai/DeepSeek-V4.1-Flash`）与企业内网网关（`http://10.0.2.81:3000/v1`：`GLM-5.3-Flash`、`DeepSeek-V4.1-Flash-1017`、`DeepSeek-V4-Flash`）实测模型名；后续所有卡严禁使用未在网关/平台实测清单中出现的模型名，`W04` 视觉选型一律从 `LLMGateway.list_vision_candidates()` 取真实候选；
   - **三通道可配置路由（`ModelRouter` / `LLMGateway`）**：
     - `text_channel`（日常 AXTree 文本感知与规划）：默认绑定 **`GLM-5.3-Flash`**（`demo` 为 `zai-org/GLM-5.3-Flash`，OpenAI 兼容 `/v1` 协议，支持内网私有网关与硅基流动通道平滑切换）；
     - `vision_channel`（ROI 局部裁剪 + SoM 视觉定位）：支持多候选多模态模型配置槽位（为 `W04` 的 20～30 张真实 UI 截图实测选型提供统一调用与 `list_vision_candidates()` 横向对比接口，选定后一键设默认）；
     - `batch_offpeak_channel`（夜间批量任务低谷通道）：内置低谷时段路由策略（可配置时间窗，默认北京时间 `02:00-08:00`，或显式 `force_offpeak=True`），自动将合规的夜间批量任务路由至 **`DeepSeek` 低谷半价档**（`demo` 为硅基流动 `deepseek-ai/DeepSeek-V4.1-Flash` 半价档）；
   - **工程基线收口**：`requirements.txt` 精确钉死依赖版本，`.idea/` 纳入 `.gitignore`，红线与文档卫生机检内置于白名单文件 `tests/test_w01_settings_and_gateway.py`；
   - **统一出网脱敏与防凭证外泄护栏（`core/privacy_sanitizer.py`）**：
     - 在网关 `chat()` / `chat_vision()` / `chat_structured_with_repair()` 所有出口统一挂载脱敏器：拦截 GB 11643 校验合法的 18 位身份证号、语境银行卡号，并增设 **Vault 秘密值扫描护栏**（若调用方误将已注册敏感秘钥字符串拼入 Prompt，直接阻断抛 `SecretLeakBlockedError` 而非外发）；
   - **确定性报错回灌自愈原语（`chat_structured_with_repair`）**：
     - 接收目标 Pydantic v2 Schema 或校验回调，当模型输出 JSON 解析失败或字段语义校验报错时，自动将精确报错信息拼入下一轮 user 反馈消息重新请求（最多 `max_repair_rounds` 次，默认 2 次），严禁靠正则硬拼凑字段；
   - **精确 Token 与费用账本（`UsageLedger`）**：
     - 线程安全按通道与模型累加 `prompt_tokens`、`vision_tokens`、`completion_tokens` 与基于 `Decimal`（`ROUND_HALF_UP` 至 `0.0001` 元）计算的估算成本，支持单任务快照与多档预算熔断阈值检查接口；
   - **运行时资源与并发配置中心（`core/settings.py`）**：
     - 集中读取环境变量，所有并发与存储配额参数化且均给合理起步默认值（如 `BROWSER_POOL_MAX_SESSIONS=2` 适配 4C8G 起步、`AUDIT_FRAME_RETENTION_DAYS=30`、`AUDIT_MAX_DISK_GB=10`、`AUDIT_IMAGE_FORMAT=webp`、`AUDIT_IMAGE_QUALITY=75`），严禁代码内写死机器规格。

---

## 二、技术接口契约（写入 `INTERFACE.md` 首版）

1. **`core/settings.py`**：
   - `AppSettings`（Pydantic `BaseSettings` / dataclass 加载器）：集中管理 `MODEL_ENV`、`BROWSER_POOL_MAX_SESSIONS`、`OFFPEAK_START_HHMM`、`OFFPEAK_END_HHMM`、`AUDIT_FRAME_RETENTION_DAYS`、`AUDIT_MAX_DISK_GB`、`AUDIT_IMAGE_FORMAT`、`AUDIT_IMAGE_QUALITY`、`STRICT_INNER_MODEL_ONLY`。
2. **`core/privacy_sanitizer.py`**：
   - `SecretLeakBlockedError(RuntimeError)`
   - `sanitize_messages(messages: list[dict], forbidden_secrets: Sequence[str] = ()) -> tuple[list[dict], dict[str, int]]`（保全多模态 `image_url` 结构不破坏）。
3. **`core/llm_gateway.py`**：
   - `ChannelKind = Literal["text", "vision", "batch_offpeak"]`
   - `RouteSelection`（dataclass：`channel`, `model_key`, `model_name`, `base_url`, `is_offpeak_active`, `price_in_per_1k`, `price_out_per_1k`）
   - `LLMResponse`（dataclass：`content`, `route`, `prompt_tokens`, `vision_tokens`, `completion_tokens`, `cost_rmb: Decimal`, `latency_ms`, `sanitized_stats`）
   - `LLMGateway`:
     - `resolve_route(channel: ChannelKind, *, model_override: str | None = None, is_batch: bool = False, now_local: datetime | None = None) -> RouteSelection`
     - `chat(messages, *, channel="text", model_override=None, is_batch=False, temperature=None, timeout=None, forbidden_secrets=()) -> LLMResponse`
     - `chat_vision(messages, *, image_bytes_list, model_override=None, detail="auto", forbidden_secrets=()) -> LLMResponse`
     - `chat_structured_with_repair(messages, schema_model, *, channel="text", max_repair_rounds=2, validator_fn=None, forbidden_secrets=()) -> tuple[BaseModel, list[LLMResponse]]`
     - `usage_summary() -> dict`（按通道与总计输出 `Decimal` 字符串化费用与 Token 计数）。

---

## 三、文件白名单（仅允许创建以下文件）

- 工程规范与交接文档：
  - `AGENTS.md`
  - `HANDOVER.md`
  - `INTERFACE.md`
  - `README.md`
  - `docs/cards/00-全量串行任务卡总览与里程碑依赖.md`（已建）
  - `docs/cards/W01-项目骨架_AGENTS纪律与双通道LLM网关路由卡.md`（本卡）
- 项目工程配置：
  - `.gitignore`
  - `.env.example`
  - `requirements.txt`
  - `pytest.ini`
  - `config/models.yaml`
- 核心源码模块：
  - `core/__init__.py`
  - `core/settings.py`
  - `core/privacy_sanitizer.py`
  - `core/llm_gateway.py`
  - `backend/__init__.py`、`range/__init__.py`（空包占位，明确顶层结构）
- 自动化测试：
  - `tests/__init__.py`
  - `tests/test_w01_settings_and_gateway.py`

---

## 四、可机检验收标准（全部须实跑全绿）

1. **文档红线机检**：
   - `AGENTS.md` 第一章经脚本断言完整包含三项硬条款（`LLM-First` + `报错回灌`、`安全闸门唯一例外`、`零重叠` 全部 6 款产品名称），且全仓库文档零工期字样、UTF-8 无 BOM + LF（`crlf=0`）。
2. **离线单元测试全绿（`tests/test_w01_settings_and_gateway.py`，0 外网 Token）**：
   - `test_default_text_channel_routes_to_glm53_flash`：常规文本任务路由到 `GLM-5.3-Flash`；
   - `test_vision_channel_supports_candidate_model_override`：视觉通道支持通过 `model_override` 切换候选 VLM（供 `W04` 横向评测）；
   - `test_offpeak_batch_routes_to_deepseek_and_daytime_falls_back`：传入 `now_local` 为 `02:00` 批量任务路由至 `DeepSeek` 低谷档；传入 `14:00` 常规时段回落文本主通道；
   - `test_privacy_sanitizer_masks_pii_and_preserves_multimodal_image`：文本与多模态 `image_url` 消息内 18 位身份证/银行卡脱敏且 `image_url` 结构无损；
   - `test_secret_leak_guard_blocks_vault_password_in_prompt`：若消息意外包含注册在 `forbidden_secrets` 中的口令明文，直接抛出 `SecretLeakBlockedError` 且底层的 HTTP/SDK 客户端调用计数为 `0`；
   - `test_structured_repair_loop_feeds_validation_error_back_to_llm`：模拟首轮返回非法 JSON / 缺必填字段，断言网关自动把校验报错信息追加回灌至第 2 轮对话并成功收敛返回合法 Pydantic 实例；超 `max_repair_rounds` 时显式抛异常不造假；
   - `test_usage_ledger_uses_decimal_quantization`：多通道并发累加 Token 与费用账本，验证精度使用 `Decimal`（无 `float` 漂移）且线程安全；
   - `test_settings_concurrency_and_audit_storage_configurable`：验证 `BROWSER_POOL_MAX_SESSIONS`、`AUDIT_FRAME_RETENTION_DAYS`、`AUDIT_MAX_DISK_GB` 默认值（4C8G 起步 2 并发）及环境变量动态覆盖生效。
3. **运行验收命令**：
   - `pytest tests/ -q --tb=short` 全绿零跳过零失败；
   - 核对 `git status -s` 严格落在 `W01` 白名单内，汇报结果待用户确认后再执行首笔中文 commit。
