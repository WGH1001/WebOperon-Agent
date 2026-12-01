# W16 · 域名白名单租户级管理与 ADMIN 界面卡

> **状态**：已验收待入库（v1.4，2026-12-01：SQLite 186 / PG16 32 / 前端 16 文件 68 / 构建通过；启用闭环、审计失败回滚与两处小硬化已实测；等待用户确认后提交）
> **前置**：`W15`（已入库 `8fbb38c` / `c70ffe8`）
> **性质**：V1.0 维护态管理面增强。**不改变** L3 物理闸门、`Decimal` 反读、Vault 盲填、Domain Allowlist、验证码零绕过、归属/租户隔离六项冻结安全语义；白名单仍然是**大模型零裁决权**的确定性硬门禁。
> **约定变更**：用户明确「后续需求与既有约定冲突时改约定，不做折中」。本卡据此把「合规页严格只读」调整为「Vault 仍严格只读，域名白名单新增 ADMIN 管理面」，但管理面必须满足本卡的安全不变量。

---

## 一、背景与目标

当前域名白名单只有部署期入口：`config/domain_allowlist.yaml` 由 `deploy/Dockerfile.app:18` COPY 进镜像，新增域名必须改文件、重建 app；`ComplianceView.vue` 是「严格只读 · 零 Vault 写操作入口」，没有白名单写界面。用户实测时无法在界面找到添加入口，且每次加域都要重建镜像。

目标：

1. **租户级白名单模板**：ADMIN 可在界面新建/编辑/停用**本租户**的域名白名单模板，无需重建镜像；内置模板保持全局只读。
2. **任务链路打通**：租户模板出现在任务下发页的「域名白名单模板」下拉框中；该租户发起的任务可用，其他租户不可见、不可用。
3. **安全不降级**：白名单仍是导航、认证重定向、API 调用、点击、Playwright 路由全入口的物理硬门禁；LLM 没有任何写入白名单的工具或权限；所有变更需 ADMIN 身份 + 当前口令再验证 + Append-Only 审计。
4. **保留既有靶场与标书演示**：`builtin_range` / `bidguard_demo` 行为不变，W14 红队 R6 与全量发布门禁零回归。

**非目标（本卡不做）**：

- 不开放任意 URL 直接访问；
- 不开放 Vault 凭证写界面（Vault 仍只读；凭证登记继续走现有受控脚本/API，若需界面另立安全卡）；
- 不允许租户 ADMIN 修改 `config/domain_allowlist.yaml` 中的全局内置模板；
- 不新增第三方依赖；不修改 W14 封板卡。

---

## 二、数据模型与解析口径

新增 `backend.backend_allowlist_profiles` 表（PG 表数 `20 -> 21`，SQLite 同步建表）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `tenant_id` | `varchar(64)` | 租户 ID，复合主键 |
| `profile_id` | `varchar(64)` | 模板 ID，复合主键；租户内唯一 |
| `name` | `varchar(128)` | 展示名称 |
| `track` | `varchar(32)` | 仅 `live_demo` / `customer_prod`；`automated_range` 保留给内置靶场 |
| `enabled` | `boolean` | 停用后不参与任务选择与校验 |
| `authorization_id` | `varchar(64)` | 关联本租户 `backend_authorizations` 的电子授权 ID |
| `valid_until` | `timestamptz` | 模板有效期；到期自动拒绝 |
| `allowed_hosts_json` | `text` | `[{pattern, ports, allow_any_port, schemes}]` |
| `auth_redirect_hosts_json` | `text` | 同上，认证跳转域 |
| `path_prefixes_json` | `text` | 路径前缀数组，默认 `["/"]` |
| `created_by` / `updated_by` | `varchar(64)` | 操作者 user_id |
| `created_at_iso` / `updated_at_iso` | `timestamptz` | 审计时间 |

解析规则：

- **全局内置模板**（YAML）优先且只读；租户模板 ID 不得与任何内置 ID 冲突（`builtin_range`、`bidguard_demo`、`customer_enterprise_template` 为保留 ID）。
- **租户模板**按 `(tenant_id, profile_id)` 隔离；`GET /api/v1/allowlist/profiles` 只返回“全局 + 当前租户”的并集，并新增 `source: "builtin" | "tenant"`、`editable: bool` 字段。
- **每次浏览器会话**构建该租户的只读白名单快照（全局 + 本租户启用且未过期模板），会话内所有 `assert_allowed` 使用该快照；模板变更只影响新会话，运行中的会话不被静默扩权。
- **guard 分流（实现口径）**：内置模板继续使用全局 `DomainAllowlistGuard`（告警、行为与 W14 R6 完全不变）；租户模板使用「全局 + 本租户」的会话快照 guard。`AsyncBrowserPool` 新增 `guard_resolver(task_id, profile_id)` 注入点，**`acquire(task_id, profile_id)` 两参签名保持不变**；`TaskManager` 在启动任务前解析并缓存 `task_id -> guard`，`BrowserPool` 通过 resolver 取用。不得通过修改 `acquire` 签名破坏 W03/W04/W14 既有测试桩。
- **guard 缓存生命周期**：`TaskManager` 的 `task_id -> guard` 缓存必须在 `_release_task_session` 及 `start_task` 所有异常分支（含 `browser_pool.acquire` 失败、取消、超保活、L3 挂起释放）清理；不得跨任务泄漏或复用旧模板快照。
- **停用/编辑语义**：模板变更只影响新会话；运行中的会话继续使用启动时快照直到结束（不追溯扩权，也不追溯收权）；如需「立即吊销运行中会话」另立安全卡。到期仍由 `assert_allowed` 实时拒绝。
- **任务启动校验**：`TaskManager.start_task` 在创建浏览器会话前校验 `profile_id` 属于全局或当前租户；跨租户直接 `403` / `OWNER_ISOLATION_VIOLATION` 审计，绝不进入浏览器。

---

## 三、接口设计（实现后同步 `INTERFACE.md`）

### 3.1 读取

- `GET /api/v1/allowlist/profiles`：保留现有字段，新增 `source`、`editable`、`tenant_id`（内置模板 `tenant_id=null`）、`allowed_hosts`、`auth_redirect_hosts`（完整主机规则，供编辑与「从内置模板复制」回填）；返回全部（含 `enabled=false`）供管理面板展示；任务/批量下拉在前端过滤 `enabled`，不新增查询参数。
- 前端 `frontend/src/types/api.ts::AllowlistProfile` 既有字段保持不变；新增 `source`、`editable`、`tenant_id`、`allowed_hosts`、`auth_redirect_hosts` **全部声明为可选（`?`）**，并新增 `AllowlistHostRule`；既有 `w12ComplianceView.spec.ts` / `w13_model_config_and_batch.spec.ts` 的 mock 无需补字段。
- `POST /api/v1/allowlist/check`：支持租户模板；跨租户模板返回 `403`，未知模板 `404`；停用/过期模板返回 `403`；不产生浏览器会话。

### 3.2 租户模板写操作（仅 ADMIN）

- `POST /api/v1/tenant/allowlist/profiles`：新建。
- `PUT /api/v1/tenant/allowlist/profiles/{profile_id}`：编辑。
- `POST /api/v1/tenant/allowlist/profiles/{profile_id}/disable`：停用（软停用，保留审计记录）。
- `POST /api/v1/tenant/allowlist/profiles/{profile_id}/enable`：启用（v1.4 补；与停用对称，复用同一 `current_password: SecretStr` 再验证与限流；启用后仅新会话可用，运行中会话保持启动快照）。

请求体统一包含：

```json
{
  "current_password": "<当前登录口令，SecretStr，仅用于再验证>",
  "profile_id": "bidguard_lan",
  "name": "标书后台局域网演示",
  "track": "live_demo",
  "valid_days": 30,
  "allowed_hosts": [{"pattern": "192.168.0.110", "ports": [8000], "schemes": ["http"]}],
  "auth_redirect_hosts": [{"pattern": "192.168.0.110", "ports": [8000], "schemes": ["http"]}],
  "path_prefixes": ["/"]
}
```

校验与安全：

- `assert_permission(user, PERM_TENANT_MANAGE)`；
- `AuthStore.authenticate_user(tenant_id, username, current_password)` 再验证；失败返回 `401`，并写 `ALLOWLIST_PROFILE_REAUTH_FAILED` 审计（不含口令）；
- 口令使用 `SecretStr`，绝不进入日志、审计 payload、SSE、响应；
- 输入校验：`profile_id` 为 `^[a-z][a-z0-9_]{2,31}$` 且非保留 ID；`track` 仅 `live_demo/customer_prod`；`valid_days` 1–365；端口 1–65535；`schemes` 仅 `http/https`；host 禁止空值、空白、控制字符、反斜杠、userinfo、`javascript:`/`data:`；通配仅允许 `*.` 前缀；`path_prefixes` 必须以 `/` 开头且不得含 `*`；
- 新建时**必须调用既有 `TaskManager.register_tenant_authorization(...)`**（内部同步写 Vault 授权表、`tenant_vault_bindings` 与 `backend_authorizations` 投影；严禁只写 `backend_authorizations` 或直接 `save_authorization_projection`，否则后续无法注册 Vault 凭证）；`authorization_id` 可由请求显式提供（必须同租户且 profile 一致），缺省生成 `AUTH-<PROFILE>-<随机>`；`allowlist_profile_id` 指向新模板；`grantee_role` 默认 `ADMIN`，允许 `USER`；
- 审计事件：`ALLOWLIST_PROFILE_CREATED` / `ALLOWLIST_PROFILE_UPDATED` / `ALLOWLIST_PROFILE_DISABLED` / `ALLOWLIST_PROFILE_ENABLED` / `ALLOWLIST_PROFILE_REAUTH_FAILED`，统一 `task_id=f"admin-allowlist:{tenant_id}:{profile_id}"`（命中既有 `admin-` 合成前缀，`isExportableAuditTaskId` 自动过滤，无需改 `batch_and_models.ts` / `report_exporter.py`），payload 包含操作者、租户、模板 ID、变更前后 host 规则；**不含任何 Vault 凭证或口令**；
- **审计失败回滚（v1.4）**：创建/编辑/停用/启用的状态变更与 `_append_audit_strict` 必须成对处理：审计持久化抛 `AuditPersistenceError` 时，创建要删除本次 profile 并吊销本次自动创建的授权（Vault + `tenant_vault_bindings` + `backend_authorizations` 投影），编辑要恢复 before 行，停用/启用要恢复原 `enabled`；回滚后返回 `503` `AUDIT_PERSISTENCE_FAILED`，不得留下未审计的生效变更。回滚自身失败时记录日志并仍 fail-closed；显式传入的既有授权不在回滚中删除；
- **授权自动创建默认值**：`grantor_name` 取当前 ADMIN 的 `display_name`（缺省用 username），`allowed_actions=("login", "declare")`、`max_single_amount_yuan=None`、`valid_from=now`、`valid_until=模板 valid_until`；请求显式提供 `authorization_id` 时必须属于本租户且 `allowlist_profile_id` 一致，否则 `403`；
- **再验证限流**：按 `tenant_id:user_id` 做 60s 滑动窗口（建议 5 次失败），超限返回 `429` 并写 `SECURITY_ALERT`（`reason=ALLOWLIST_PROFILE_REAUTH_RATE_LIMITED`），不新增枚举；
- 不提供任何 LLM Tool 注册；Agent 的工具清单中不存在白名单写操作。
- **唯一解析入口**：`TaskManager.build_tenant_allowlist_guard(tenant_id)` 与 `TaskManager.resolve_allowlist_guard(tenant_id, profile_id)` 负责合并全局 + 本租户模板；`BrowserPool.guard_resolver` 仅在装配期注入、按 `task_id` 取已缓存 guard，不得在池内自行扩展模板。`backend/app.py` 的 `/allowlist/profiles`、`/allowlist/check` 与 `backend/batch_manager.py` 的建批前置校验统一走该入口。

---

## 四、前端设计

### 4.1 合规审计台

在 `ComplianceView.vue` 增加 `AllowlistManagementPanel.vue`（仅 `ADMIN` 渲染）：

- 上半区：全局内置模板只读表（`source=builtin`，显示「部署期配置，不可在租户界面修改」）。
- 下半区：租户模板表（`source=tenant`），列：ID、名称、轨道、有效期、启用、授权 ID、操作（编辑/停用或启用）。
- 「新建白名单模板」表单：名称、ID、轨道、有效期、允许主机规则（pattern/端口/协议，可增删行）、认证跳转域、路径前缀、再验证口令；支持「从内置模板复制」预填。
- 「测试 URL」输入框调用 `POST /api/v1/allowlist/check`，显示 allowed/blocked 与匹配 scope。
- 「停用/编辑」确认文案明确：**仅影响新会话**，运行中任务继续使用启动快照；需要立刻停止请在任务页取消对应任务。
- 租户表操作列按 `enabled` 显示「停用」或「启用」；启用与停用共用同一个再验证口令弹层（文案区分），启用成功后任务/批量下拉重新可选，审计写 `ALLOWLIST_PROFILE_ENABLED`。
- `VaultSummaryPanel.vue` 增加 `showAllowlist` prop（默认 `true`）；`ComplianceView` 对 ADMIN 传 `false`，由 `AllowlistManagementPanel` 统一展示白名单，避免两套重复表；USER 继续看只读表。
- `compliance-mode-badge` 文案必须继续包含「只读」（如「Vault 严格只读 · 白名单仅 ADMIN 可维护」），保住 `w12ComplianceView.spec.ts`。
- `AuditTimelinePanel.vue` 的 `EVENT_KIND_OPTIONS` 增加四个新事件，时间轴可按类型筛选。
- 页面顶部保留 Vault 只读徽章；新增「白名单：仅 ADMIN 可维护」徽章，明确 Vault 仍无写入口。

### 4.2 任务下发页

`TaskSubmitPanel.vue` 的模板下拉框显示 `source` 标签（内置/租户）；租户模板仅本租户可见。选中后凭证下拉的 `allowlist_profile_id` 自动联动不变。`TaskSubmitPanel.vue` 与 `BatchView.vue` 的下拉框均过滤 `prof.enabled`（停用模板只在管理面板可见），默认选择也只从 enabled 列表取；后端 `start_task` / 批次前置校验对停用或过期模板一律 fail-closed，前端过滤仅为 UX。

---

## 五、允许修改（白名单）

- `backend/state_store.py`（新表、CRUD、启动建表、创建回滚所需的 `delete_allowlist_profile`）；
- `backend/models.py`（模板 CRUD/响应/再验证 Schema，含启用请求）；
- `backend/app.py`（读取/写入/启用端点、审计失败回滚、租户模板装配、审计、任务启动校验接线）；
- `backend/task_manager.py`（仅租户模板校验与会话白名单快照接线）；
- `backend/batch_manager.py`（批量建批的租户模板校验接线，复用 `TaskManager` resolver）；
- `core/domain_allowlist.py`（支持外部模板集合/租户快照，不改变解析与阻断语义）；
- `core/browser_pool.py`（新增 `guard_resolver` 注入点，保持 `acquire` 两参签名；按租户选择会话 guard）；
- `core/audit_models.py`（新增 `ALLOWLIST_PROFILE_CREATED/UPDATED/DISABLED/ENABLED/REAUTH_FAILED` 五个审计事件枚举）；
- `scripts/migrate_sqlite_to_pg.py`（新表加入迁移清单）；
- `frontend/src/views/ComplianceView.vue`、新增 `frontend/src/components/AllowlistManagementPanel.vue`；
- `frontend/src/components/TaskSubmitPanel.vue`（模板来源标签/联动，不改提交契约）；
- `frontend/src/views/BatchView.vue`（仅 profile 下拉过滤 `enabled`）；
- `frontend/src/components/VaultSummaryPanel.vue`（`showAllowlist` prop，避免 ADMIN 看到两套重复白名单表）；
- `frontend/src/components/AuditTimelinePanel.vue`（`EVENT_KIND_OPTIONS` 补 4 个新枚举）；
- `frontend/src/api/analytics.ts`、`frontend/src/types/api.ts`；
- `frontend/tests/w16_allowlist_management.spec.ts`；
- `tests/test_w16_allowlist_management.py`、`tests_pg/test_w16_allowlist_management_pg.py`；
- `tests_pg/test_w14_pg_sealing.py`（**仅**表数断言与 docstring `20 -> 21`，其余安全断言零改动）；
- `tests_pg/test_pg_persistence_and_migration.py`（**仅**表数断言 `20 -> 21` 与新增表 subset）；
- `tests_pg/test_w13_5_user_model_config_pg.py`（**仅** docstring 表数 `20 -> 21`，如涉及）；
- `README.md`、`INTERFACE.md`、`HANDOVER.md`、`docs/cards/00-全量串行任务卡总览与里程碑依赖.md`、本卡。

> `tests/test_w14_redteam_sealing.py` **默认不修改**：本卡采用 guard resolver 保持 `acquire(task_id, profile_id)` 两参签名与全局告警断言不变；若实现确需改动，必须先停手报审查侧追授，不得自行修改封板红队用例。

**禁止**：`core/safety_gate.py`、`core/action_executor.py`、`core/credential_vault.py`、`core/audit_chain_store.py`、`core/audit_frame_store.py` 的安全语义；`config/domain_allowlist.yaml` 的内置模板内容；`docs/cards/W14-*`；Vault 凭证写界面；任意 URL 直访；新增依赖。

---

## 六、验收标准（当场实跑）

1. **租户模板 CRUD + 启停闭环**：ADMIN 在界面新建 `demo_lan`（`192.168.0.110:8000`，30 天）→ 列表出现 `source=tenant`，响应含 `allowed_hosts` / `auth_redirect_hosts`，编辑与「从内置模板复制」可完整回填；编辑后任务下拉立即可选；停用后任务下拉与批量下拉均不可选，旧任务不受影响；直接调 API/批量建批使用停用模板同样 fail-closed；随后 `enable` 成功、任务/批量下拉重新可选并写 `ALLOWLIST_PROFILE_ENABLED`；批量建批可用该模板，跨租户批量 `403`/`404`。
2. **任务链路**：用该模板创建授权与凭证（测试夹具），提交任务到内置 RangeServer 的随机端口，成功进入 `PENDING_HUMAN_APPROVAL` 或完成；`http://example.com/` 被阻断；`javascript:`、userinfo、空白字符、超端口、超期模板全部阻断。另用该模板页面中的外链/重定向触发一次运行期超域，断言任务 `TERMINATED_SECURITY`、租户审计出现 `SECURITY_ALERT`，且会话快照 guard 的 `get_alerts()` 被 `ActionExecutor` / `TaskPlanner` 消费（不是只留在内存）。
3. **租户隔离**：租户 B 的 ADMIN 对租户 A 模板的 GET/PUT/任务启动全部 `403`/`404` 并写审计告警；租户 A 不能编辑/停用 `builtin_range` 或 `bidguard_demo`；USER 调写接口 `403`，界面无写控件。
4. **再验证**：创建/编辑/停用/启用四个写入口，错误口令均 `401` 且写 `ALLOWLIST_PROFILE_REAUTH_FAILED`；正确口令成功；口令不出现在日志、审计、SSE、响应。
5. **审计链**：`ALLOWLIST_PROFILE_CREATED/UPDATED/DISABLED/ENABLED/REAUTH_FAILED` 进入 Append-Only 链，`task_id` 为 `admin-allowlist:{tenant_id}:{profile_id}`，payload 含 before/after 且无密钥；`/audit/timeline?scope=all` 对 ADMIN 可见五类新事件，USER 不能看到他人/跨租户事件；`isExportableAuditTaskId` 自动过滤 `admin-` 前缀，无需改导出器。
6. **回归**：`pytest tests/ -q --tb=short`、`pytest tests_pg/ -q --tb=short`、`vue-tsc --noEmit`、`vitest run`、`vite build` 全绿；既有 `w12ComplianceView.spec.ts`（`compliance-mode-badge` 含「只读」）与 `w13_model_config_and_batch.spec.ts` 零改动通过；`tests/test_w14_redteam_sealing.py` R1–R10 与 `tests_pg/test_w14_pg_sealing.py` 零 `skip`/`xfail`；**W14 PG 封板用例仅按本卡授权把表数断言/docstring `20 -> 21`，其余安全断言零改动；W14 R6 的 `browser_pool.allowlist_guard.get_alerts()` 全局告警断言保持通过**；基线不低于 v1.3（SQLite `185`、PG16 `32`、前端 `16 files / 67`，新增用例后按实测回填）。
7. **迁移**：PG 新表 `backend.backend_allowlist_profiles` 建表成功（表数 `21`）；SQLite 回退正常；`scripts/migrate_sqlite_to_pg.py` 包含新表；`tests_pg/test_pg_persistence_and_migration.py` 的表数断言同步 `20 -> 21`；旧库数据不受影响。
8. **卫生**：UTF-8 无 BOM + LF；`core/` / `backend/` 零 `print()`；`git status -s` 严格落白名单；无明文密钥。
9. **启用闭环（v1.4）**：停用 → 启用 → 任务/批量下拉恢复；跨租户 enable `403`/`404`；USER enable `403`；审计出现 `ALLOWLIST_PROFILE_ENABLED`，before/after `enabled` 正确；运行中会话不被追溯影响。
10. **审计失败回滚（v1.4）**：monkeypatch `_append_audit_strict` 抛 `AuditPersistenceError`，分别调用创建/编辑/停用/启用：创建后 profile 不存在且自动授权已吊销，编辑/停用/启用恢复 before 状态；返回 `503` `AUDIT_PERSISTENCE_FAILED`；不得出现“状态已变但无审计”的用例通过。
11. **小硬化（v1.4）**：创建时跨租户同名返回的 `409` 文案不得泄露“其他租户已存在”（改为通用不可用提示）；`VaultSummaryPanel` 在 `showAllowlist=false` 时不再请求 `/allowlist/profiles`。

---

## 七、安全不变量（实现时逐条对照）

- 白名单写入路径**只有** ADMIN JWT + 当前口令再验证；LLM 工具清单零入口；
- 每次浏览器会话使用**租户快照**；运行中会话不因模板变更扩权；**内置模板仍走全局 guard（W14 R6 全局告警断言不变），租户模板走快照 guard，二者由 `TaskManager.resolve_allowlist_guard` 分流**；
- **停用/启用/编辑不追溯运行中会话**（快照语义），到期由 `assert_allowed` 实时拒绝；启用仅影响新会话；如需立即吊销另立安全卡；
- 租户模板只影响本租户；全局内置模板不可在租户界面改写/停用；批量建批与任务启动共用同一解析入口；
- 任务启动、导航、认证重定向、API 调用、点击、Playwright 路由仍走 `DomainAllowlistGuard.assert_allowed`；
- `TaskManager` 的 `task_id -> guard` 缓存在 `_release_task_session` 与 `start_task` 所有异常分支（含 `browser_pool.acquire` 失败）清理；缓存 miss/异常一律 fail-closed；
- 租户快照 guard 的 `get_alerts()` 由现有 `ActionExecutor` 的 `BLOCKED_ALLOWLIST` / `TaskPlanner` 的 `TERMINATED_SECURITY` 路径消费，运行期超域必须写本租户审计链；不得只记录在内存 guard 中；
- **审计失败回滚**：创建/编辑/停用/启用必须与 `_append_audit_strict` 成对；审计失败时回滚本次状态变更并返回 `503` `AUDIT_PERSISTENCE_FAILED`，绝不留下未审计的生效变更；
- Vault 仍无写 UI；凭证明文零回显；
- 任何异常/未知 `profile_id` 一律 fail-closed，不回落为“允许任意域名”。

---

## 八、验收回执（实现侧填写）

| 项目 | 实测结果 |
|---|---|
| 租户模板 CRUD / 再验证 / 审计 | v1.4：创建/编辑/停用/启用闭环 + 5 类审计事件全过；授权经 `register_tenant_authorization` 落 Vault 并可注册凭证；错误口令 401、5 次失败后 429；口令零出现在日志/审计/响应 |
| 任务链路 / 跨租户阻断 | 租户模板任务 `COMPLETED`；运行期超域 `TERMINATED_SECURITY` + `SECURITY_ALERT`，会话快照 `get_alerts()` 有告警；停用模板 start_task/batch 均 403 `ALLOWLIST_PROFILE_UNAVAILABLE`；启用后任务链路恢复；跨租户/USER enable 403；跨租户 `KeyError`→404/`403` |
| SQLite / PG16 / 前端 | SQLite `186 passed`；PG16 `32 passed`；`vue-tsc` 0 错误、`vitest 16 files / 68 passed`、`vite build` 通过 |
| W14 发布门禁 | R1–R10 全过；W14 PG 封板仅表数断言/docstring `20 -> 21`，其余安全断言零改动；零 `skip`/`xfail` |
| 迁移与卫生 | PG 21 表；`scripts/migrate_sqlite_to_pg.py` 含新表；BOM 0 / CRLF 0 / `print()` 0；测试夹具无明文口令/凭据字面量 |
| v1.4 启用 / 审计回滚 | 启用/停用闭环与 `ALLOWLIST_PROFILE_ENABLED` 通过；注入 `AuditPersistenceError` 后创建删除模板并吊销自动授权（Vault/绑定/投影）、编辑/停用/启用恢复 before，四类均返回 503 `AUDIT_PERSISTENCE_FAILED`；显式既有授权保留 |
| v1.4 小硬化 | 跨租户同名创建 409 统一「白名单模板 ID 不可用」；`VaultSummaryPanel showAllowlist=false` 不再请求 `/allowlist/profiles` |

**结论**：v1.4 验收通过，已验收待入库；用户确认后再提交。

---

## 九、审查侧追授与 W14 回归口径（2026-12-01）

- 追授 `tests_pg/test_w14_pg_sealing.py`：**仅**表数断言与 docstring `20 -> 21`；`audit` 表只追加触发器、Vault 零泄漏、归属隔离等安全断言零改动。
- 追授 `tests_pg/test_pg_persistence_and_migration.py`：**仅**表数断言 `20 -> 21` 与新增表 subset；迁移安全断言零改动。
- `tests_pg/test_w13_5_user_model_config_pg.py`：**仅** docstring 表数口径 `20 -> 21`。
- `tests/test_w14_redteam_sealing.py` **默认零改动**；若实现确需改桩，必须先停手报审查侧追授，不得自行修改封板红队用例。
