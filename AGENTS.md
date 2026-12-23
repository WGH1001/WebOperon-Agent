# AGENTS · 行者（WebOperon）工程红线与协作纪律

> 任何 AI（架构侧 / 实现侧 / 新会话接续）参与 **行者 · WebOperon（Web 自主执行 Agent）** 前**必读**。
> 全量规划与卡清单见 `docs/cards/00-全量串行任务卡总览与里程碑依赖.md`；完整项目状态见 `HANDOVER.md`。

## 冷启动口令

新会话开场标准句：

> 「先读取 AGENTS.md 和 HANDOVER.md，然后读 docs/cards/ 里最新一张卡，汇报理解后等我派活。」

---

## 一、核心架构红线与唯一例外条款（违反 = 返工）

1. **LLM-First 感知规划 + 确定性沙盒验证 + 报错回灌自愈**：
   - **页面语义理解、表单字段映射、非标控件对齐、任务拆解与异常绕行**一律由大模型（LLM / VLM）作为第一感知者完成（Structured Outputs / Tool Calling），**严禁用硬编码业务正则表达式或脆硬 XPath 替代页面语义理解**；
   - **数值核算（金额全程 `Decimal`，`ROUND_HALF_UP` 量化至 `0.01` 元，费用账本量化至 `0.0001` 元，严禁 `float`）、目标网页 DOM 回读对账、已蒸馏轨迹回放与 Pydantic Schema 校验** 100% 由确定性 Python 代码执行；
   - 当校验报错、JSON 解析失败或表单触发校验红字时，确定性代码**严禁自行硬凑修补语义**，必须把精确错误上下文回灌给大模型，在有界轮次内触发自我修正（`chat_structured_with_repair`）；超出轮次仍未收敛则显式降级挂起转人工，绝不编造。

2. **安全闸门唯一例外条款（Non-Bypassable Safety Gate）**：
   以下四项安全红线是“LLM-First”原则的**唯一硬例外**——大模型对其拥有**零裁决权**，永远由底层确定性执行引擎物理锁死，不可通过任何 Prompt 引导、网页间接注入或模型参数绕过：
   - **① L3 不可逆高危动作物理拦截**：所有触发提交、确认下单、支付、转账、删除、注销、发布、盖章等不可逆操作，在执行器代码层强制拦截挂起为 `PENDING_HUMAN_APPROVAL`，弹窗展示局部 ROI 核验截图与 `Decimal` 逐字段反读对账表，等待人工签章放行后方可执行单次点击；
   - **② `Domain Allowlist` 域名白名单硬门禁**：浏览器导航与操作严格锁定于授权记录允许的域名列表（含显式认证跳转域），一旦发现超域跳转立即物理阻断并记录安全告警；
   - **③ `Credential Vault` 凭证内存盲填**：目标系统账号密码采用 `AES-256-GCM` 静态加密存储，登录时由隔离执行器直接注入浏览器内存上下文，**凭证明文永不进入 LLM Prompt、前端界面、截图帧或日志**；核心网关同时拦截误拼接的敏感秘钥原文（`SecretLeakBlockedError`）；
   - **④ 反机器人与验证码零绕过红线**：严禁调用任何自动化破解、打码或规避脚本绕过 CAPTCHA、滑块、短信验证码、扫码或人脸核验；一旦检测到此类挑战，必须立刻转入 `WAITING_HUMAN_TAKEOVER` 推实时画面由授权人工接管完成。

3. **与 6 个已有产品的零重叠边界声明**：
   本项目严守“**跨 Web 系统浏览器自主 UI 操作执行 + 人机协同审批**”主赛道，与团队既有及在研 6 款智能体保持 **0% 功能重叠**：
   - `合同风险审查智能体`：仅审静态合同文本风险与改写，本项目不做合同条款审查；
   - `财务分析智能体`：仅做财报指标计算与经营分析诊断，本项目不做财务报表分析；
   - `采购辅助智能体`：仅做采购需求预算预审、发询价函与 3 家比价台账，本项目不替代生成采购比价台账，仅在需跨第三方平台填报回执时承接 UI 执行；
   - `标书合规智能体`：仅聚焦招投标文书防废标体检、偏离表与标书撰写（但可作为本项目的**人工实弹演示目标系统之一**，经白名单接入测试跨页面操作）；
   - `企业政策资质预审助手`：仅做政策申报条件匹配初筛，本项目不做政策条件预审；
   - `AI 录音设备 Agent`：仅做现场会议录音转写与纪要摘要，本项目不涉硬件录音转写。

4. **LLM 网关双通道路由、脱敏与资源可配置纪律**：
   - 全局出网调用唯一收敛至 `core/llm_gateway.py` 三通道出口（日常 AXTree 文本通道与视觉通道当前默认均绑定 `DeepSeek-V4.1-Flash`，保留 `GLM-5.3-Flash` 为可切换候选，夜间低谷批量通道支持 `DeepSeek` 半价档），统一经 `core/privacy_sanitizer.py` 脱敏与秘钥防泄拦截；
   - `demo` 通道统一走硅基流动（`https://api.siliconflow.cn/v1`：默认 `deepseek-ai/DeepSeek-V4.1-Flash`，次选 `zai-org/GLM-5.3-Flash`，其中夜间低谷 `02:00-08:00` 享半价档）；`prod` 通道走企业内网网关（`http://10.0.2.81:3000/v1`：默认 `DeepSeek-V4.1-Flash-1017`，次选 `GLM-5.3-Flash`）；
   - **后续所有卡严禁使用未在网关/平台实测清单中出现的模型名，`W04` 视觉选型评测一律从 `LLMGateway.list_vision_candidates()` 读取真实候选模型。**
   - 服务器资源、Chromium 浏览器农场并发席位（4C8G 起步建议 `BROWSER_POOL_MAX_SESSIONS=1~2`，按硬件可配不写死）、审计截图帧压缩格式（WebP/JPEG）、保留期 TTL 与磁盘配额上限均通过 `core/settings.py` + 环境变量动态配置。

5. **跨平台工程卫生**：
   - 所有文本代码、配置与文档统一 `encoding='utf-8'`（无 BOM）+ `newline='\n'`（LF，`crlf=0`）；
   - 核心库模块（`core/`）保持静默（禁止 `print()` 污染标准输出）；
   - Windows 开发终端 PowerShell 5.1 严禁使用 `&&` 串联命令，统一使用 `;` 或独立调用校验。

---

## 二、验收与双轨靶场纪律

1. **分层验收、全绿入库（W35.2）**：
   - **小热修 / 单点补丁（如 `Wxx.x`）默认门禁**：本卡专项测试 + 关联模块测试 + `tests/test_w14_redteam_sealing.py`（红队 R1–R10） + 代码卫生检查（`BOM=0`、`CRLF=0`、`NO_NL=0`、`git diff --check`、`APP_VERSION` 未递增、受保护文件零改动）；前端有改动时追加 `vue-tsc --noEmit` 与对应 vitest；完成后汇报实测结果待用户确认 commit。
   - **完整功能卡封卡 / 发版前门禁**：全量 SQLite `NO_PROXY=127.0.0.1,localhost .venv/Scripts/python.exe -m pytest tests/ -n auto -q --tb=short`（`pytest-xdist` 为**开发机测试依赖**，不进生产 `requirements.txt`；开发机安装：`.venv/Scripts/python.exe -m pip install pytest-xdist==3.9.0`；并发下用例须保证隔离性，固定端口改用独立端口、临时目录用 `tmp_path`） + PG16 全量 `pytest tests_pg/ -q --tb=short`（PG 保持**单进程**，严格 `24` 表） + 前端 `vue-tsc --noEmit`、`vitest run`、`vite build` 全绿 + 双 Compose `config --quiet` 为 0；
   - 任一门槛未全绿零回归不得进入提交确认流程。
2. **双轨靶场机制**：
   - **自动化机检轨**：内置高仿真靶场（`range/`，覆盖登录滑块、非标下拉、Excel 上传、L3 不可逆提交与回执）承担全部离线 pytest 与端到端探针回归，确保 100% 离线可复现；
   - **人工实弹演示轨**：自家标书智能体（`BidGuard-Agent`）后台及后续真实客户业务网站通过 `Domain Allowlist` 白名单接入，承担实机演示与盲测验真。
3. **验收靠实测不靠汇报**：任何“已修好/已通过”断言必须以当场跑出的命令实测结果为准；状态断言（如未提交文件数、测试项数、commit 链）必跑命令核实，严禁凭记忆转述。
4. **产出物入盘必机检**：检查文件编码、LF、语法、`git status -s` 是否严格匹配当前任务卡白名单。

---

## 三、开发与拆卡纪律（不定工期、不砍功能）

1. **全量功能不裁剪、不定工期**：严禁为了赶进度私自砍掉任务卡规划功能；所有规划文档与任务卡严禁写入具体开发天数或工期承诺。
2. **严格串行、卡内白名单封控**：每次只实施一张卡；严禁越出当前卡白名单改动无关模块，接口签名变更须同步更新 `INTERFACE.md`。
3. **文档立即同步纪律**：每完成一张卡验收后，立即同步 `HANDOVER.md`、对应 `docs/cards/W*.md` 状态与实测数据，以及涉契约变更时的 `INTERFACE.md`。

---

## 三·五、V1.0 封板声明（W14）

- 自 **V1.0.0（W14 封板）** 起项目进入维护态：L3 物理闸门、`Decimal` 反读、Vault 盲填、Domain Allowlist、验证码零绕过五项基础安全语义，与归属/租户隔离，共六项冻结，不得以任何功能迭代为由降级。
- 后续安全修复与功能演进一律另开补丁卡/新卡，**不得直接修改已冻结的 W14 封板卡**；验收数据与已知限制以 `docs/RELEASE_NOTES_v1.0.md` 与 `docs/W14-红队与封板验收报告.md` 为准。
- **W15 体验收敛（2026-12-01 用户授权）**：默认演示账号收敛为 `op1`（`USER`）+ `admin1`（`ADMIN`）两账号，其余账号由管理员按需添加；模型配置页采用「快捷填充模板」，每个账号的个人 BYOK 仅本账号生效。该迭代不改六项安全语义，后续同类收敛仍须立卡、走白名单与全量回归。
- 发布门禁必跑：`tests/test_w14_redteam_sealing.py`（R1–R10）与 `tests_pg/test_w14_pg_sealing.py`，零 `skip`/`xfail`。

---

## 三·六、版本号迭代与发版打包纪律（W33）

- **单一事实源**：应用版本号以 `backend/version.py` 中的 `APP_VERSION` 为唯一权威来源，`FastAPI(..., version=APP_VERSION)`、`GET /health` 响应体的 `"version"` 字段及离线打包脚本统一以此为准。
- **平时开发不动版本号**：日常开发、新增功能、修复缺陷或合入任务卡期间，**一律不更新版本号**（保持当前发版号不变）。
- **发版同步清单**：仅当用户明确要求**打包部署包 / 正式发版**时，才按以下单一清单同步递增版本号（语义化版本 `MAJOR.MINOR.PATCH`）：
  1. `backend/version.py`（`APP_VERSION`）
  2. `frontend/package.json`（`version`，并同步 `frontend/package-lock.json` 顶层版本号）
  3. `docker-compose.yml`（`weboperon-{browser-farm,app,nginx}:<ver>` 显式固定 tag）
  4. `docker-compose.prod.yml`（`weboperon-{browser-farm,app,nginx}:<ver>` 显式固定 tag）
  5. `install.sh`（`APP_VERSION="<ver>"`）
- **镜像标签红线**：**严禁使用 `:latest`**；**严禁在 `docker-compose*.yml` 中使用 `.env` 变量覆盖镜像版本 tag**（如 `${APP_VERSION}`），避免 `.env` 残留旧值导致换目录升级误拉旧镜像。

---

## 四、commit 确认纪律

1. **严禁未经用户确认自行 `git commit` 或 `git amend`**。
2. 默认工作姿势：完成单卡实现 → 跑通机检验收与白名单核对 → 向用户汇报改动清单与实测结果 → 收到用户明确确认后执行单笔中文 commit（一卡一笔 commit）并如实回执哈希。
