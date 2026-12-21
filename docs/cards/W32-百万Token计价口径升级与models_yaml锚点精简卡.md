# W32 · 百万 Token 计价口径升级与 models.yaml 锚点精简卡

> **状态**：已完成（代码与测试已落盘，待用户确认后入库）
> **前置**：`W31`（代码 `fd4102c` / 基线 `81bc8b59`；SQLite `301 passed` / PG16 `41 passed` [24 表] / 前端 `37 files / 147 passed` / `vue-tsc` 0 / `vite build` 通过 / 禁用词 `W18_FILES_TOTAL=39 W18_HITS=0`）
> **性质**：跨项目计价口径统一（对齐 Contract-Review-Agent 与 BidGuard-Agent E55 的「元 / 百万 Tokens」口径）与配置精简卡；**通过幂等补列复用 `backend.tenant_model_configs` 与 `backend.user_model_configs` 维持 PG 24 表不变**；**不新增任何第三方依赖**；W14 六项冻结安全语义、租户/个人权限隔离与红队门禁（R1–R10）**零降级、零回归**。

---

## 一、待解决问题与改造目标

1. **三套智能体计价口径不一致导致误填风险**：
   - 合同审查与标书体检均已升级为行业通用的 **「元 / 百万 Tokens」**（如 DeepSeek 输入 `2.0` / 输出 `8.0` 元/百万，GLM-5.3-Flash `0.8` / `2.8` 元/百万），而 WebOperon 仍沿用「元 / 1K Tokens」（`0.0020` / `0.0080`），多系统并行运维时极易出现 1000 倍填错单价的事故；
   - 原 `backend/auth_store.py` 对 `tenant_price_*_per_1k` 强制按 4 位小数截断（最小精度 `0.0001` 元/1K = `0.1` 元/百万），无法精确表达低价内网模型（如 `0.028` 元/百万）。
2. **`config/models.yaml` 重复平铺过长（128 行）**：
   - `prod` 与 `demo` 下 `text` / `vision` / `batch_offpeak` 三个通道反复粘贴同一套 `model_name` / `base_url` / `api_key_env` / `temperature` / 单价，维护成本高、视觉凌乱。
3. **平滑兼容原则**：
   - 新增 `*_per_1m` 作为主口径，同时在网关、模型接口与历史数据读取层保留 `*_per_1k` 向后兼容，确保既有 301 个 SQLite 单测与 41 个 PG16 单测零破坏。

---

## 二、改造清单

### 1. `config/models.yaml`：切百万单价 + YAML 锚点瘦身（128 行 → 约 65 行）

- 顶层显式增加 `pricing_unit: "per_1m_tokens"`，并新增 `x-models:` 锚点复用区，抽取 `prod`（`DeepSeek-V4.1-Flash-1017`、`GLM-5.3-Flash`）与 `demo`（`deepseek-ai/DeepSeek-V4.1-Flash`、`zai-org/GLM-5.3-Flash`）的公共配置块；
- 保持 `environments → prod/demo → channels → text/vision/batch_offpeak → models` 既有结构完全不变（`yaml.safe_load` 解析后仍严格满足 `test_w01_settings_and_gateway.py` 全部结构、白名单模型名与禁用词断言）；
- 各模型单价升级为 `price_in_per_1m` / `price_out_per_1m`（严格与原 `/1K` 单价数值等价）：
  - `DeepSeek-V4.1-Flash-1017` / `deepseek-ai/DeepSeek-V4.1-Flash`（常规）：`"2.0000"` / `"8.0000"`；
  - `deepseek-ai/DeepSeek-V4.1-Flash`（`demo.channels.batch_offpeak` 02:00~08:00 夜间半价）：`"1.0000"` / `"4.0000"`；
  - `GLM-5.3-Flash` / `zai-org/GLM-5.3-Flash`：`"0.8000"` / `"2.8000"`。

### 2. 网关百万 Token 双口径解析与精算（`core/llm_gateway.py`）

- **配置解析双口径兼容**：新增统一辅助解析函数 `_parse_model_prices(m_cfg)`：
  - 优先读取 `price_in_per_1m` / `price_out_per_1m`（`Decimal`）；
  - 若缺失（兼容旧测试传入的临时 `extra_models.yaml`），回落读取 `price_in_per_1k` / `price_out_per_1k` 并乘以 `Decimal("1000")` 归一化为每百万单价；
  - 同步派生兼容值 `price_in_per_1k = (price_in_per_1m / Decimal("1000")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)`（`price_out_per_1k` 同理）。
- **数据结构与目录输出扩展**：
  - `RouteSelection` 新增 `price_in_per_1m: Decimal | None = None`、`price_out_per_1m: Decimal | None = None`（未显式传入时在 `__post_init__` 由 `price_in_per_1k * 1000` 自动派生，兼容既有单测直接构造 `RouteSelection(price_in_per_1k=...)`），保留 `price_in_per_1k` / `price_out_per_1k`（确保 `test_w01` 与 `test_w13` 的 `Decimal("0.0010")` / `Decimal("0.0020")` 断言零破坏）；
  - `TenantLLMContext` 新增 `tenant_price_in_per_1m: Decimal | None = None`、`tenant_price_out_per_1m: Decimal | None = None`，保留 `tenant_price_in_per_1k` / `tenant_price_out_per_1k`；
  - `list_catalog_models()` / `list_vision_candidates()` 返回项新增 `price_in_per_1m`、`price_out_per_1m`（规范 4 位小数字符串，禁止科学计数法），保留 `price_in_per_1k` / `price_out_per_1k`。
- **精算口径升级（`chat`）**：
  - `BYOK` 自备估算：优先使用 `tenant_price_in_per_1m` / `tenant_price_out_per_1m` 按 `(Decimal(p_tok + v_tok) / Decimal("1000000")) * p_in_1m + (Decimal(c_tok) / Decimal("1000000")) * p_out_1m` 计算；若仅传旧 `tenant_price_*_per_1k` 则回落乘以 `Decimal("1000")` 后再按百万口径计算；
  - 平台 `CATALOG` 计费：统一使用 `route.price_in_per_1m` / `route.price_out_per_1m` 按除以 `Decimal("1000000")` 精算（结果仍量化至 4 位小数 RMB）。

### 3. 持久化幂等补列、双向兼容与 PG16 迁移（`backend/auth_store.py`, `backend/models.py`, `backend/app.py`, `backend/task_manager.py`, `scripts/migrate_sqlite_to_pg.py`）

- **数据库幂等补列（维持 PG 严格 24 表）**：
  - `TenantModelConfigORM`（`backend.tenant_model_configs`）与 `UserModelConfigORM`（`backend.user_model_configs`）新增 2 列：`tenant_price_in_per_1m: Mapped[str | None] = mapped_column(String(32), nullable=True)`、`tenant_price_out_per_1m: Mapped[str | None] = mapped_column(String(32), nullable=True)`；
  - 在 `AuthStore._ensure_schema_and_migrate_roles()`（SQLite 与 PG16 双路径）以及 `scripts/migrate_sqlite_to_pg.py`（幂等 `ALTER TABLE` + 两张表的 `_copy_table_rows` 列名单与缺列回填：若旧库无 `_per_1m` 列但存在 `_per_1k` 值，自动按 `Decimal(per_1k) * Decimal("1000")` 格式化回填）完整同步。
- **读写双向同步口径（避免小单价截断与老调用断裂）**：
  - 写入时（`upsert_tenant_model_config` / `upsert_user_model_config`）：
    - 若请求提供 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`，原样量化 4 位小数存入 `*_per_1m`（可精确表示 `0.0280` 元/百万等低价模型），并按 `per_1m / Decimal("1000")` 同步更新兼容列 `*_per_1k`；
    - 若请求仅提供旧字段 `tenant_price_in_per_1k` / `tenant_price_out_per_1k`（兼容旧 API 与历史单测），按原逻辑存 `*_per_1k` 并自动乘 `Decimal("1000")` 同步写入 `*_per_1m`；
    - 若两边均显式清空（`None`），两对列同步置 `None`（计为「未计量」）；
  - 读取时（响应构造与 `backend/task_manager.py` 组装 `TenantLLMContext`）：
    - 优先读取 `row.tenant_price_in_per_1m` / `row.tenant_price_out_per_1m`；若为 `None` 但历史旧列 `row.tenant_price_in_per_1k` / `row.tenant_price_out_per_1k` 非空，自动按 `Decimal(per_1k) * Decimal("1000")` 派生回显与计费，实现存量历史记录无缝升级。
- **接口模型与权限边界（`backend/models.py`, `backend/app.py`）**：
  - `CatalogModelItemResponse` 新增 `price_in_per_1m: str`、`price_out_per_1m: str`（保留 `price_in_per_1k` / `price_out_per_1k`）；`TenantModelCatalogResponse` 新增 `pricing_unit: Literal["per_1m_tokens"] = "per_1m_tokens"`；
  - `TenantModelConfigStoredResponse` 与 `TenantModelConfigUpdateRequest`（及其复用请求体）新增 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（继续使用 `parse_optional_decimal_cost` 严格拒绝 `float`、`bool`、负数与 `NaN`，且允许合法非负值含 `0`）；
  - **权限红线不变**：普通用户调用 `PUT /api/v1/user/model-config` 时，若传入 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（与既有 `*_per_1k` 同样口径），严格按既有限制拦截或忽略保护，单价仍仅系统管理员可改；管理员修改日志同时记录 `*_per_1m` 变更。

### 4. 前端全面切换「元 / 百万 Tokens」（`frontend/src/types/api.ts`, `frontend/src/views/ModelConfigView.vue`）

- `frontend/src/types/api.ts`：
  - `CatalogModelItem` 新增可选 `price_in_per_1m?: string`、`price_out_per_1m?: string`；`TenantModelCatalogResponse` 新增可选 `pricing_unit?: 'per_1m_tokens' | 'per_1k_tokens'`；
  - `TenantModelConfigStored` / `TenantModelConfigUpdatePayload` 新增可选 `tenant_price_in_per_1m?: string | null`、`tenant_price_out_per_1m?: string | null`（保留旧 `*_per_1k` 字段兼容历史测试 mock）。
- `frontend/src/views/ModelConfigView.vue`：
  - 输入框标签、列表表头、提示文案全部切换为 **「元 / 百万 Tokens」**（保留全部既有 `data-testid` 不变）；
  - `REFERENCE_PRICE_TABLE` 与 `resolveReferencePrice()` 升级为每百万参考价：
    - `kimi-k3.1-pro-highspeed`：`26.0000` / `136.0000`；
    - `kimi-k3.1-pro` / `moonshot`：`13.0000` / `68.0000`；
    - `glm-5.3-flashx`：`2.0000` / `7.0000`；
    - `glm-5.3-flash` / `bigmodel`：`0.8000` / `2.8000`；
    - `qwen3.8-flash`：`0.8000` / `2.7000`；
    - `qwen4-max` / `dashscope`：`10.0000` / `30.0000`；
    - `DeepSeek Flash`（默认/高峰档）：`2.0000` / `8.0000`（提示文案注明空闲档 02:00-08:00 约 `1.0000/4.0000` 元/百万）；
  - 目录回显与草稿加载：优先读 `tenant_price_*_per_1m`（目录项优先读 `price_*_per_1m`），若后端或旧 mock 仅返回 `*_per_1k` 则自动乘以 `1000` 格式化为每百万值展示；
  - 表单提交：管理员提交 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（普通用户同样绝不发送任何 `tenant_price_*` 字段）；
  - 全站保持 `w18` 禁用词 `0` 命中。

---

## 三、允许修改白名单

- 配置与核心：`config/models.yaml`、`core/llm_gateway.py`；
- 后端与迁移：`backend/auth_store.py`、`backend/models.py`、`backend/app.py`、`backend/task_manager.py`、`scripts/migrate_sqlite_to_pg.py`；
- 前端：`frontend/src/types/api.ts`、`frontend/src/views/ModelConfigView.vue`；
- 测试：
  - 新建 `tests/test_w32_per_1m_pricing_and_models_yaml.py`；
  - 新建 `tests_pg/test_w32_pg_per_1m_pricing_migration.py`；
  - 新建 `frontend/tests/w32_per_1m_pricing_ui.spec.ts`；
  - 同步更新受前端输入单位切换影响的两处既有前端单测断言：`frontend/tests/w13_5_personal_model_config.spec.ts`、`frontend/tests/w25_sse_scripts_presets_and_policy.spec.ts`；
- 文档：`HANDOVER.md`、`INTERFACE.md`、`docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、本卡。

**禁止修改**：W14 六项冻结安全语义模块（`core/safety_gate.py`、`core/credential_vault.py`、`core/domain_allowlist.py`）；`.env*` 与 `docker-compose*.yml` 既有行；PG 严格保持 **24 表**；不新增第三方依赖。

---

## 四、验收标准

1. **后端与内核（`tests/test_w32_per_1m_pricing_and_models_yaml.py`）**：
   - `config/models.yaml` 行数显著精简且使用 YAML 锚点，`yaml.safe_load` 后 `prod`/`demo` 三通道结构与模型白名单完整等价，`pricing_unit == "per_1m_tokens"`；
   - 网关精算验证：常规档（`2.0 / 8.0` 元/百万）、夜间半价档（`1.0 / 4.0` 元/百万）、低价 BYOK 模型（如 `0.0280 / 0.1000` 元/百万，验证不再被 4 位 `/1K` 截断为 0）与旧 `price_*_per_1k` YAML 兼容回落全部精确到 4 位小数 RMB；
   - API 双向兼容与权限校验：管理员提交 `tenant_price_*_per_1m` 持久化并同步兼容字段；旧调用仅传 `tenant_price_*_per_1k` 自动派生 `*_per_1m`；历史仅存 `*_per_1k` 的数据库记录读取与计费自动换算为 `*_per_1m`；传入 `float` / 负数被 `422` 拒绝；普通用户提交 `tenant_price_*_per_1m` 严格不越权生效。
2. **PG16 实库迁移验收（`tests_pg/test_w32_pg_per_1m_pricing_migration.py`）**：
   - 幂等补列后 PG 仍严格保持 **`24` 表**；验证新列 CRUD 及 `scripts/migrate_sqlite_to_pg.py` 将仅含历史 `*_per_1k` 的 SQLite 记录迁移至 PG16 时自动回填 `*_per_1m`。
3. **前端交互验收（`frontend/tests/w32_per_1m_pricing_ui.spec.ts` + 同步后的 `w13_5`、`w25`）**：
   - 页面标签、表头、提示与「填入参考单价」均为 **元 / 百万 Tokens** 口径；
   - 后端仅返旧 `*_per_1k` mock 时前端自动 ×1000 显示；管理员保存发送 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`；普通用户不展示输入框且提交体不含任何 `tenant_price_*` 字段；全站 `w18` 禁用词 `TOTAL_HITS=0`。
4. **全量回归与卫生校验**：
   - SQLite（`NO_PROXY=127.0.0.1,localhost`）：`pytest tests/ -q --tb=short` 全绿零跳过（含 `W01`、`W12.5`、`W13`、`W14 R1–R10`、`W32`）；
   - PG16（注入 `.env` 中 `WEBOPERON_TEST_DATABASE_URL`）：`pytest tests_pg/ -q --tb=short` 全绿零跳过（严格 `24` 表）；
   - 前端：`npx vue-tsc --noEmit` 0 错误、`npx vitest run` 全绿、`npm run build` 成功、`w18` 禁用词 `0` 命中；
   - 双 Compose `config --quiet` 均返回 `0`、`CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` 返回 `0`。

---

## 五、实测验收记录

- **落盘状态**：代码、配置、迁移、前端与测试均已落盘，待用户确认后入库（未执行 `git commit`）。
- **SQLite 全量回归（`NO_PROXY=127.0.0.1,localhost`）**：`307 passed, 0 failed, 0 skipped`（43 文件，412.62s，含新增 `tests/test_w32_per_1m_pricing_and_models_yaml.py` 6 项及 W14 红队 R1–R10 全绿）。
- **PostgreSQL 16 全量回归（`127.0.0.1:15433/weboperon_test`）**：`43 passed, 0 failed, 0 skipped`（15 文件，72.95s，实建四 Schema 严格保持 `24` 表，含 `tests_pg/test_w32_pg_per_1m_pricing_migration.py` 2 项）。
- **前端门禁**：`npx vue-tsc --noEmit` `0` 错误；`npx vitest run` `38 files / 150 passed, 0 failed, 0 skipped`（含新增 `frontend/tests/w32_per_1m_pricing_ui.spec.ts` 3 项及同步后的 `w13_5`/`w25`）；`npm run build`（`vite build`）通过（3.03s）；禁用词扫描 `FILES_SCANNED=40 TOTAL_HITS=0`。
- **配置与卫生校验**：`config/models.yaml` 128 行精简至 61 行，`yaml.safe_load` 结构、白名单模型名、`pricing_unit == "per_1m_tokens"` 与通道 `timeout_sec` 覆盖均通过；双 Compose `config --quiet` 均为 `0`；`CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`；`git diff --check` = `0`。
