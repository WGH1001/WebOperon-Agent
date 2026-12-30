# 新服务器部署手册（Debian 12 · 公司内网 · 行者 WebOperon）

> 适用场景：公司分配一台全新 IP 的最小化 Debian 12（x86_64）虚拟机/物理机，离线部署 **行者 · WebOperon V1.1.5（含 W33 绑定目录挂载、W35.8~W35.12 双层容错/自动补采/定时采集/只读 API Key、W35.13 按月留锚点自动清理、W35.14 安全稳定性加固与单表重采、W35.15 新增 4409 扩展为 25 表及月份自动补零、W35.16 历史批次通用「一键补采新增表」与折叠/筛选/排序、W35.17 无数据表黄标预警外显与原生串行「一键补采全部缺失月」）** 五容器应用；同时涵盖常规换目录无损升级、旧版命名卷一次性迁移与 3 分钟快速回退。
>
> 端口与架构口径：生产入口默认 **80**（`NGINX_HTTP_PORT`，可经 `--port <端口>` 调整）；本地开发/冒烟为 **8080**；PostgreSQL 在生产编排中不暴露宿主机端口（本地开发编排映射 **15433**）；严禁分配禁用端口 **8081**（VMware NAT）。服务器按“一台机器一个智能体、一个独立 IP”分配，行者默认使用 80，无需与其他智能体错开端口。Debian 12 默认在 `root` 会话下直接执行 `./install.sh` / `./ctl.sh`，**无需加 `sudo`**。
>
> 核心思路：**公司网络外网受限，系统软件源与 Docker 安装走国内镜像；应用镜像用离线包带走，不在服务器上联网拉取或构建。** 裸机初始化与标书/合同手册保持同一套流程；第二章起按行者 V1.1.5 规范定制。

---

## 〇、部署前环境摸底

### 0.1 系统与资源

| 项目 | 最低建议 | 检查命令 |
| --- | --- | --- |
| 操作系统 | Debian 12（bookworm，amd64） | `cat /etc/os-release \| head -2` |
| CPU / 内存 | 4C8G 起步（`BROWSER_POOL_MAX_SESSIONS=1~2`）；4 并发建议 8C16G | `nproc; free -h` |
| 磁盘空间 | 至少 30GB 可用空间（离线包约 885 MiB + 载入镜像 + PG 数据 + 审计帧 + 批量直采产物） | `df -h /` |
| 容器运行时 | Docker Engine ≥ 24 + `docker compose` 插件 | `docker --version; docker compose version` |
| 基础工具 | `openssl`、`curl`、`tar`、`sha256sum` | `command -v openssl curl tar sha256sum` |
| 时区与时钟 | `Asia/Shanghai` 且 NTP 已同步 | `timedatectl` |

```bash
cat /etc/os-release | head -2        # 系统与版本号：Debian 12=bookworm、Ubuntu 22.04=jammy
                                     # 镜像源 URL 里的代号需与这里对齐，Ubuntu 需换 ubuntu 源
df -h /                              # 离线部署包约 885 MiB，镜像载入与数据目录建议预留 ≥30GB
free -h                              # 4C8G 起步；4 个浏览器并行席位建议 8C16G
nproc                                # 浏览器农场并发受 CPU/内存双重约束
timedatectl                          # 当前时区与时间（审计、审批过期、Token 有效期都依赖它）
```

### 0.2 网络三查（IP / 网关 / DNS）

```bash
ip -4 addr show | grep inet          # 本机 IP（确认和公司分配的一致）
ip route | head -3                   # 默认网关（default via x.x.x.x）
cat /etc/resolv.conf                 # 当前 DNS
```

```bash
# 连通性分段排查：
ping -c 2 <网关IP>                          # ① 网关通不通
ping -c 2 223.5.5.5                         # ② 外网 IP 通不通
getent hosts mirrors.aliyun.com             # ③ 域名解析通不通
curl -I -m 5 https://mirrors.aliyun.com     # ④ HTTPS 出网通不通
```

> 判读：①通②通③失败 → 纯 DNS 问题，执行一.2 即可；②就不通 → 找公司网络组放行；全通 → 环境正常，照第一章走。走 IP 直连的内网模型网关（如 `http://10.0.2.81:3000/v1`）不受 DNS 影响。

### 0.3 端口与既有服务（服务器默认 80）

```bash
ss -tlnp | grep -E ':(80|8080|8090|15433)\b'   # 服务器重点确认 80；8080/15433 仅本地联调使用
docker ps -a --format 'table {{.Names}}\t{{.Ports}}\t{{.Status}}' 2>/dev/null
```

服务器按“一台机器一个智能体、一个独立 IP”分配，行者默认使用 **80**，不需要与标书、合同审查等智能体错开端口。行者的 PostgreSQL、Redis、浏览器农场都只在容器内网，生产编排不映射宿主机端口。

`8080`（Web 入口）与 `15433`（PostgreSQL 映射）属于**本机 Docker Desktop 开发/冒烟端口**，只用于本地联调，不会出现在服务器生产编排中；本地同时跑多个项目时再按需错开即可。

### 0.4 Docker 现状

```bash
docker --version && docker compose version   # 都有输出则跳过第一章第 5 步
```

---

## 一、裸机初始化（每台新机器必做，约 10 分钟）

> **前置网络条件说明**：本章第 3~5 步依赖机器在初始化阶段临时连通阿里云源或内网 APT 源。**若目标服务器彻底断网，请先由运维预装 Docker Engine ≥ 24 与 `docker-compose-plugin`，或直接从 ESXi 已有 Docker 的模板虚机克隆（见第五章）**；本离线包只含应用容器镜像，不含 OS 层 `.deb`。

```bash
# 1.【可选·视公司规范】修改 root 密码
passwd

# 2. 配置 DNS（最小化 Debian 默认未配 DNS）
echo "nameserver 223.5.5.5" > /etc/resolv.conf

# 3. 换阿里云 apt 源（默认 sources.list 仅含 cdrom）
sed -i 's/^deb cdrom/#deb cdrom/' /etc/apt/sources.list
echo "deb https://mirrors.aliyun.com/debian/ bookworm main contrib non-free non-free-firmware" >> /etc/apt/sources.list
echo "deb https://mirrors.aliyun.com/debian/ bookworm-updates main contrib non-free non-free-firmware" >> /etc/apt/sources.list
apt update

# 4. 时区改上海 + 开启 NTP 自动对时（审计时间、审批过期与 Token 有效期都依赖准确时钟）
timedatectl set-timezone Asia/Shanghai
apt install -y systemd-timesyncd
sed -i 's/^#*NTP=.*/NTP=ntp.aliyun.com/' /etc/systemd/timesyncd.conf
systemctl enable --now systemd-timesyncd
systemctl restart systemd-timesyncd
timedatectl status    # 预期 System clock synchronized: yes

# 5. 安装 Docker（官方源 get.docker.com 通常被公司网络拦截，走阿里镜像）
apt install -y ca-certificates curl gnupg
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://mirrors.aliyun.com/docker-ce/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://mirrors.aliyun.com/docker-ce/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list
apt update && apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# 6. 验证
docker run --rm hello-world && docker compose version
```

> 若服务器需解析公司内部域名，在 `/etc/resolv.conf` 追加内网 DNS 行，公共 DNS 保留作兜底。时钟不同步时，审计时间戳、审批单过期时间和 JWT 有效期都会异常，先解决 NTP 再部署应用。

---

## 二、行者 WebOperon 离线应用部署（V1.1.5）

### 2.1 离线部署包目录结构

解压 `weboperon-deploy-1.1.5.tar.gz`（约 **885.14 MiB** / `928,134,578` 字节，SHA-256：`f54bd9560027cf7f4071c71d3c7ec3212be56a5523082791d8dde10bf62fc05d`）后，顶层目录名为 `weboperon-deploy-1.1.5/`：

```text
weboperon-deploy-1.1.5/
├── weboperon-app.tar              # 后端服务镜像（weboperon-app:1.1.5）
├── weboperon-browser-farm.tar     # Chromium 浏览器农场镜像（weboperon-browser-farm:1.1.5）
├── weboperon-infra.tar            # 基础设施镜像（weboperon-nginx:1.1.5 + postgres:16.8-alpine + redis:7.4.3-alpine）
├── docker-compose.prod.yml        # 五容器生产编排（固定 name: weboperon，全绑定目录挂载，固定镜像 tag）
├── install.sh                     # 一键安装：生成/核验 .env → 校验 SHA256SUMS → docker load → 启动 → 探活 → 种子账号
├── ctl.sh                         # 日常运维：status/health/logs/restart/recreate/up/down/backup（自动探测 prod compose）
├── config/                        # 只读挂载至 app:/app/config:ro（改配置无需重打镜像）
│   ├── domain_allowlist.yaml
│   ├── models.yaml
│   ├── safety_policy.yaml
│   └── tier_budgets.yaml
├── deploy/
│   ├── nginx/nginx.conf           # 上传体积、SSE/WS 透传与静态 SPA 配置
│   └── .env.docker.example        # 环境变量模板（install.sh 首次运行时生成根目录 .env）
└── SHA256SUMS                     # 全部 12 项产物的 SHA-256 校验清单
```

> Compose 中虽保留了 `build:` 段，但离线部署**只使用 `--no-build`**（`install.sh` 与 `./ctl.sh up` 已内置），不要执行 `--build`；离线包内不含构建上下文与 Dockerfile。镜像标签均已锁定具体版本号（如 `1.1.5`），严禁使用 `:latest` 或在 `.env` 中覆盖镜像版本 tag。

### 2.2 数据持久化目录规范（彻底取消命名卷）

自绑定目录规范起，**所有持久数据均位于当前部署目录下的 `./data/`**，不再依赖 Docker 命名卷：

| 宿主机目录 | 容器内路径 | 属主/权限要求 | 说明 |
| --- | --- | --- | --- |
| `./data/pgdata` | `postgres:/var/lib/postgresql/data` | **保持 `postgres` 默认 uid 70**（严禁 `chown 10001`） | PostgreSQL 16 四 Schema（严格 24 表） |
| `./data/redis-data` | `redis:/data` | 默认 | Redis 7 数据目录（当前容器保留未接入） |
| `./data/app-data` | `app:/app/data` | `10001:10001` | `audit_frames` / `uploads` / `distilled_scripts` / `downloads`（批量直采产物与清单） |
| `./config` | `app:/app/config:ro` | 只读挂载 | 4 份策略/模型/白名单 YAML 配置 |

### 2.3 全新部署（上传与一键安装）

```bash
# 本地上传至目标服务器（MobaXterm 拖拽或 scp）
scp weboperon-deploy-1.1.5.tar.gz root@<服务器IP>:/root/

# 服务器解压并一键安装（最小化 Debian 12 默认未装 sudo，root 下直接执行 ./install.sh）
cd /root
tar -xzf weboperon-deploy-1.1.5.tar.gz
cd weboperon-deploy-1.1.5
chmod +x install.sh ctl.sh

./install.sh                  # 默认 80，内网开箱显示 admin1/op1 快捷登录卡片（SHOW_DEMO_LOGIN=1）
./install.sh --port 8090      # 80 被系统 Nginx 等占用时
./install.sh --prod           # 正式生产安全态：关闭快捷登录卡片（SHOW_DEMO_LOGIN=0，仅账号密码登录）
./install.sh --reset-password # 按 .env 中 ADMIN_INITIAL_PASSWORD 重置 admin1/op1 密码
./install.sh --prepare-only   # 仅生成与校验 .env，不加载镜像、不启动
```

`install.sh` 会依次完成 6 步：

1. **生成/复用 `.env`**：首次运行自动生成随机 `POSTGRES_PASSWORD`、`VAULT_MASTER_KEY`、`JWT_SECRET_KEY`、`APPROVAL_HMAC_SECRET`，按 `hostname -I` 首个 IP 写入 `CORS_ALLOWED_ORIGINS`，并将 `.env` 权限收紧为 `600`；初始密码优先读取 `ADMIN_INITIAL_PASSWORD`（兼容旧键 `DEMO_LOGIN_PASSWORD`），缺失或少于 8 位时生成 16 位随机密码并写回 `.env`；已有 `.env` 时沿用既有配置（显式传 `--port` 或 `--prod` 时按参数更新对应项）；
2. **前置安全校验**：校验四项必填密钥、`VAULT_MASTER_KEY` 长度（43/44 字符 URL-safe Base64 或 64 位 hex）以及 `NGINX_CLIENT_MAX_BODY_MB >= MAX_UPLOAD_FILE_MB + 5`（默认 `410 >= 200 + 5`）；
3. **初始化绑定数据目录**：创建 `data/pgdata`、`data/redis-data`、`data/app-data/{audit_frames,uploads,distilled_scripts}`，且**仅**对 `data/app-data` 执行 `chown -R 10001:10001`（绝不触碰 `data/pgdata` 权限）；
4. **校验与启动**：核验 `SHA256SUMS` 全部 12 项文件，执行 `docker load` 导入全部 3 卷离线镜像，并执行 `docker compose -f docker-compose.prod.yml up -d --no-build`；
5. **健康与版本探活**：等待五容器健康且 `http://127.0.0.1:${NGINX_HTTP_PORT}/health` 返回 200，解析并打印响应中的 `version` 校验信息（预期 `1.1.5`）；
6. **幂等初始化账号**：调用 `scripts/seed_dev_accounts.py` 自动创建/核对 `admin1`（ADMIN）与 `op1`（USER），仅传 `--reset-password` 时覆盖既有密码，最后输出真实访问地址与初始账号信息。

> **模型 Key 不是启动前提**：`SILICONFLOW_API_KEY` / `PRIVATE_API_KEY` 可以留空，安装完五容器即可正常启动，后续按 2.4.3 补填并执行 `./ctl.sh recreate app` 即可。
>
> **端口约定**：脚本读取 `.env` 的 `NGINX_HTTP_PORT`（模板默认 `80`），部署完成后直接访问 `http://<服务器IP>/`；仅当改过端口时才需要追加 `:端口`。

### 2.4 生产环境配置（改 `.env` 后必须重建容器）

```bash
vim .env
```

> **`.env` 语法硬纪律**：所有中文说明必须**单独成行写在变量上方**（`# 说明...`），**严禁在 `KEY=VALUE` 同行末尾追加 `# 行尾注释`**，否则 Docker Compose 可能将注释并入变量值导致解析或鉴权异常。
>
> **首次启动的硬性必填项**：`POSTGRES_PASSWORD`、`VAULT_MASTER_KEY`、`JWT_SECRET_KEY`、`APPROVAL_HMAC_SECRET`；`CORS_ALLOWED_ORIGINS` 建议一并按服务器 IP 填好。
>
> 为什么这四项要在首次启动前定好：`POSTGRES_PASSWORD` 只在 `./data/pgdata` 首次初始化时生效，后改 `.env` 而不改数据库口令会连不上；`VAULT_MASTER_KEY` 用于 AES-256-GCM 加密托管登录账号与租户 BYOK Key，换掉后旧密文无法解密；`JWT_SECRET_KEY` 换掉会使所有登录态失效；`APPROVAL_HMAC_SECRET` 换掉会使待审批确认单失效。模型 Key 与跨机只读 API Key 不涉及本地密文落库，可随时补填/轮换后重建 `app` 生效。

#### 2.4.0 四项安全配置是什么、怎么填

> `install.sh` 已自动完成本节；下面是手工步骤，便于核对或自定义密钥。

| 配置项 | 通俗作用 | 生成命令 | 填写/保存注意 |
| --- | --- | --- | --- |
| `POSTGRES_PASSWORD` | 数据库口令，应用用它连 PostgreSQL | `openssl rand -hex 24` | 只在 `./data/pgdata` 首次初始化时生效；不要含 `@ # / ? :` 或空格；以后改 `.env` 需同步在库内 `ALTER USER` |
| `VAULT_MASTER_KEY` | 给“托管登录账号”和 BYOK Key 加密/解密的总钥匙（AES-256-GCM） | `openssl rand -hex 32`（64 位 hex，等价 32 字节） | 必须恰好 32 字节；首次启动后切勿随意更换；**必须单独离线备份**，丢失将无法解密已存托管账号 |
| `JWT_SECRET_KEY` | 给登录令牌签名，防止伪造登录态 | `openssl rand -hex 32` | 至少 32 字节；换掉后全员需重新登录 |
| `APPROVAL_HMAC_SECRET` | 给“提交前人工确认单”签名，防止伪造/重放 | `openssl rand -hex 32` | 至少 32 字节；换掉后未处理的待签确认单失效 |

生成四条随机值：

```bash
cd /root/weboperon-deploy-1.1.5
openssl rand -hex 24   # 第 1 条：POSTGRES_PASSWORD
openssl rand -hex 32   # 第 2 条：VAULT_MASTER_KEY
openssl rand -hex 32   # 第 3 条：JWT_SECRET_KEY
openssl rand -hex 32   # 第 4 条：APPROVAL_HMAC_SECRET
```

把四条输出分别粘到 `.env` 对应等号后面（不要加引号、不要留空格）：

```dotenv
POSTGRES_PASSWORD=<第 1 条输出>
VAULT_MASTER_KEY=<第 2 条输出>
JWT_SECRET_KEY=<第 3 条输出>
APPROVAL_HMAC_SECRET=<第 4 条输出>
```

保存后收紧权限并备份：

```bash
chmod 600 .env
mkdir -p /opt/backup
cp .env /opt/backup/weboperon-env-$(date +%F).bak
```

> `.env` 里包含全部密钥，严禁提交 Git、发聊天/工单或截图。`VAULT_MASTER_KEY` 务必同时存进公司密码管理器或离线冷备份。

#### 2.4.1 数据库与三大安全密钥

```dotenv
# 容器默认时区（北京时间）
TZ=Asia/Shanghai
# PostgreSQL 16 主库配置（口令避免 @ # / ? : 与空白）
POSTGRES_USER=weboperon
POSTGRES_PASSWORD=<openssl rand -hex 24 生成>
POSTGRES_DB=weboperon
DB_POOL_SIZE=5
DB_MAX_OVERFLOW=10

# 三大高熵安全密钥（VAULT_MASTER_KEY 必须恰好 32 字节：43/44 字符 URL-safe Base64 或 64 位 hex）
VAULT_MASTER_KEY=<openssl rand -hex 32>
JWT_SECRET_KEY=<openssl rand -hex 32>
APPROVAL_HMAC_SECRET=<openssl rand -hex 32>
```

> 三项密钥缺省或长度不符会 fail-closed 拒启。`docker-compose.prod.yml` 顶层已固定 `name: weboperon`，配合 `./data/` 绑定目录挂载，跨目录升级不会发生命名卷错配。

#### 2.4.2 访问入口与 CORS

```dotenv
# 独立生产交付默认使用 80；若改为 8090，CORS 需同步加 :8090
NGINX_HTTP_PORT=80
CORS_ALLOWED_ORIGINS=http://<服务器IP>
```

> 浏览器通过服务器 IP 访问时，Origin 为 `http://<服务器IP>`；若仍保留模板中的 `127.0.0.1/localhost`，会导致接口被 CORS 拦截，表现为登录页空白或请求全部失败。后文 `curl` 与浏览器地址默认按 80 编写；若改过端口请自行加 `:端口`。

#### 2.4.3 模型通道

```dotenv
# 内网生产 / 客户数据不出内网
MODEL_ENV=prod
PRIVATE_API_KEY=<公司内网网关 Key>
STRICT_INNER_MODEL_ONLY=1

# 如用于公网演示环境可切为 demo 通道：
# MODEL_ENV=demo
# SILICONFLOW_API_KEY=<硅基流动 Key>

# 大模型超时与 5xx/429 瞬时重试
LLM_BYOK_TIMEOUT_SEC=180
LLM_TRANSIENT_MAX_RETRIES=2
```

模型接入三通道：

1. **prod 通道**：企业内网网关（`http://10.0.2.81:3000/v1`），默认 `DeepSeek-V4.1-Flash-1214`，候选 `GLM-5.3-Flash`；`STRICT_INNER_MODEL_ONLY=1` 时网关出口硬拦截公网地址。
2. **demo 通道**：SiliconFlow（`https://api.siliconflow.cn/v1`），默认 `deepseek-ai/DeepSeek-V4.1-Flash`，候选 `zai-org/GLM-5.3-Flash`；北京时间 `02:00-08:00` 享半价夜间低谷档。
3. **个人 BYOK**：用户在「模型配置」页自填端点/Key/模型名，经 AES-256-GCM 加密落库，仅本账号生效；未配置或异常时回落租户/平台默认通道。

> 如需调整内置模型名或单价（口径为「元 / 百万 Tokens」），可直接编辑部署目录下的 `./config/models.yaml` 后执行 `./ctl.sh restart app`，因 `./config` 为只读挂载，**无需重打镜像**。

#### 2.4.4 上传、浏览器席位、审计与登录防护

```dotenv
# 上传限制与 Nginx 防 413 约束（NGINX_CLIENT_MAX_BODY_MB >= MAX_UPLOAD_FILE_MB + 5）
MAX_UPLOAD_FILE_MB=200
NGINX_CLIENT_MAX_BODY_MB=410

# 浏览器农场并发席位（4C8G 建议 1~2；8C16G 可配 4；长任务可将 MAX_AGE 调至 7200/14400）
BROWSER_POOL_MAX_SESSIONS=2
BROWSER_SESSION_IDLE_TTL_SEC=300
BROWSER_SESSION_MAX_AGE_SEC=1800
BROWSER_REAP_INTERVAL_SEC=30

# 审计帧存储保留期与磁盘配额
AUDIT_FRAME_RETENTION_DAYS=30
AUDIT_MAX_DISK_GB=10.00
AUDIT_IMAGE_FORMAT=webp
AUDIT_IMAGE_QUALITY=75
TASK_SOURCE_TRACE_TTL_DAYS=30

# 登录图形验证码、协议弹窗确认与 HTTP 流量日志上限
LOGIN_CAPTCHA_REQUIRED=1
LOGIN_AGREEMENT_REQUIRED=1
TRAFFIC_LOG_MAX_ROWS=50000

# 自由访问模式私网/回环开关（1=放行内网/回环，云元数据与非规范 IPv4 绕过仍永久拦截；0=拦截私网/回环）
FREE_BROWSE_ALLOW_PRIVATE_IP=1
```

> 上传上限须保持联动：`MAX_UPLOAD_FILE_MB=200` 与 `NGINX_CLIENT_MAX_BODY_MB=410`（支持同传两份 200MB 大文件）；单改其中一项可能导致 413 误报。
>
> W30 多页签并行会为子任务申请独立浏览器上下文；`BROWSER_POOL_MAX_SESSIONS` 即并发席位上限，满槽时新任务自动排队等待，属于正常流控。

#### 2.4.5 批量队列与费用上限

```dotenv
# 批量队列并发与重试
BATCH_MAX_CONCURRENCY=1
# 单批最大行数（1..100000；设为 0 则不限制行数，保留 200MB 上传体积护栏）
BATCH_MAX_ROWS=500
BATCH_ROW_MAX_RETRIES=2
BATCH_OFFPEAK_POLL_INTERVAL_SEC=15
# 单批默认费用上限（RMB 4 位小数；设为 0.0000 表示不设费用上限）
BATCH_MAX_COST_RMB=100.0000
BATCH_PARKED_TTL_SEC=604800
EXPORT_PDF_MAX_CONCURRENCY=1
EXPORT_PDF_TIMEOUT_SEC=60
```

> `BATCH_MAX_ROWS=0` 与 `BATCH_MAX_COST_RMB=0.0000` 为不设限模式，适合内部演示；生产环境建议保留行数与费用上限护栏。

#### 2.4.6 【V1.1.1 / W35.9 + W35.10】批量直采默认参数与跨机只读 API Key 鉴权

V1.1.1 将 `10.0.2.103` 生产实测稳定的 5 项批量直采调度/超时参数收口为**全仓默认值**，并新增面向下游智能体（如 `RetailInsight-Agent`）的**跨机只读 `X-API-Key` 鉴权**，避免下游跨机拉取报表时触发登录图形验证码与协议拦截。

##### ① 全仓环境变量明细（已内置于 `docker-compose.prod.yml` 与 `deploy/.env.docker.example`）

| 环境变量 | 全仓默认值 | 弱网/生产建议值 | 作用说明 |
| --- | --- | --- | --- |
| `BULK_COLLECT_SERIAL_SYSTEMS` | `0` | 常规 `0`；弱网可设 `1` | `0`=BI/POS/EC 三系统错峰并发；`1`=按 BI（FineReport→FineBI）→POS→EC 顺序串行，避免弱网抢带宽 |
| `BULK_COLLECT_FINEBI_CONCURRENCY` | `3` | 常规 `3`；弱网可设 `1` | FineBI 按 `entry_id` 分组的并发路数（同 `entry_id` 组内始终串行） |
| `BULK_COLLECT_PAGE_TIMEOUT_MS` | `300000` | 默认 `300000`（ms） | 覆盖 FineBI / POS / EC 页面加载与控件等待超时上限 |
| `BULK_COLLECT_LOGIN_TIMEOUT_SEC` | `180` | 默认 `180`（s） | 单次登录令牌 / Cookie 轮询超时秒数 |
| `BULK_COLLECT_LOGIN_MAX_ATTEMPTS` | `5` | 默认 `5`（次） | 单系统登录最大尝试次数（每次失败关闭旧 context 重开新 context） |
| `BULK_COLLECT_READ_API_KEY` | 空（不启用） | `openssl rand -hex 32` | 配置后校验请求头 `X-API-Key`（`hmac.compare_digest` 恒定时间比对，日志/流量表/错误响应零明文回显） |
| `BULK_COLLECT_READ_API_TENANT_ID` | `tenant_a` | 按业务租户填写 | 绑定该只读 API Key 所属租户；跨租户批次访问严格返回 `404` |

`.env` 配置块示例（**注意中文注释必须独立成行，严禁行尾加 `#`**）：

```dotenv
# W35.9 / W35.10 批量直采默认参数与跨机只读 API Key 鉴权
# 默认 0=三系统错峰并发；弱网可设 1 按 BI→POS→EC 顺序串行
BULK_COLLECT_SERIAL_SYSTEMS=0
# FineBI 仪表板并发路数：默认 3；弱网可设 1
BULK_COLLECT_FINEBI_CONCURRENCY=3
# FineBI / POS / EC 页面加载与控件等待超时毫秒：默认 300000
BULK_COLLECT_PAGE_TIMEOUT_MS=300000
# 单次登录令牌/Cookie 轮询超时秒数：默认 180
BULK_COLLECT_LOGIN_TIMEOUT_SEC=180
# 单系统登录最大尝试次数：默认 5
BULK_COLLECT_LOGIN_MAX_ATTEMPTS=5
# 跨机只读拉数 API Key（供下游 RetailInsight-Agent 通过 X-API-Key 访问 6 个只读接口；留空表示不启用）
BULK_COLLECT_READ_API_KEY=
# 跨机只读 API Key 所属租户 ID（默认 tenant_a）
BULK_COLLECT_READ_API_TENANT_ID=tenant_a
```

##### ② 跨机只读 `X-API-Key` 最小权限边界（仍 100% 兼容原有 Bearer JWT）

`X-API-Key` **仅放行以下 6 个批量直采只读接口**（可读取绑定租户下全部已采集批次，无需走 `/api/v1/auth/login` 图形验证码）：

1. `GET /api/v1/bulk-collect/latest`（获取最新已完成/部分完成批次摘要，支持 `?target_month=YYYY-MM&area_code=QY1201`）
2. `GET /api/v1/bulk-collect/jobs`（列出绑定租户的批量直采批次列表）
3. `GET /api/v1/bulk-collect/jobs/{job_id}`（查询单笔批次详情与 24 表状态）
4. `GET /api/v1/bulk-collect/jobs/{job_id}/manifest`（获取该批次完整 `manifest.json`）
5. `GET /api/v1/bulk-collect/jobs/{job_id}/files/{report_key}`（流式下载单张报表文件）
6. `GET /api/v1/bulk-collect/jobs/{job_id}/archive.zip`（一键流式下载该批次中文 ZIP 压缩包与清单）

**严禁放行范围**：`POST /api/v1/bulk-collect/jobs`、`POST /api/v1/bulk-collect/jobs/{job_id}/cancel`、`POST /api/v1/bulk-collect/jobs/{job_id}/retry`、`DELETE /api/v1/bulk-collect/jobs/{job_id}`、`GET /api/v1/bulk-collect/catalog` 以及平台其他全部 `/api/v1/*` 业务/管理接口均维持 Bearer JWT 强鉴权，仅携带 `X-API-Key` 访问一律拒绝返回 `401`。

##### ③ 启用与跨机探活示例

```bash
# 1. 生成高熵只读 API Key，写入 .env 的 BULK_COLLECT_READ_API_KEY（不加引号、无行尾注释）
openssl rand -hex 32

# 2. 重建 app 容器使新环境变量生效
./ctl.sh recreate app

# 3. 跨机（如 RetailInsight-Agent 所在服务器）验证只读放行与写接口拒访
curl -fsS -H "X-API-Key: <你的只读Key>" "http://<行者服务器IP>/api/v1/bulk-collect/jobs"
curl -fsS -H "X-API-Key: <你的只读Key>" "http://<行者服务器IP>/api/v1/bulk-collect/latest"
# 预期返回 401（写接口严格拒绝 X-API-Key）：
curl -s -o /dev/null -w "%{http_code}\n" -X POST -H "X-API-Key: <你的只读Key>" "http://<行者服务器IP>/api/v1/bulk-collect/jobs"
```

> 审计与防泄保障：使用 `X-API-Key` 访问 6 个只读接口时，HTTP 流量日志会自动归属到绑定租户并记录 `actor_role=API_KEY_READ`、`user_id=apikey:bulk_collect_read`，全程不记录也不回显 Key 明文。

#### 2.4.7 【V1.1.2 / W35.11】批量直采定时自动采集调度

V1.1.2 将 W35.11 批量直采定时自动采集随离线包正式发布：管理员可在「一键批量采集」页面开启租户级定时任务，服务端按北京时间每日定时创建并启动批量直采作业，实现与下游智能体自动取数的无人值守闭环。该功能不新增数据库表，配置与运行状态原子写入 `./data/app-data/bulk_collect_schedules/<tenant_id>.json`，容器重启后自动重载。

##### ① 调度器开关环境变量

| 环境变量 | 代码默认值 | `docker-compose*.yml` / `.env` 模板默认值 | 说明 |
| --- | --- | --- | --- |
| `BULK_COLLECT_SCHEDULER_ENABLED` | `0`（关闭，避免污染单测） | `1`（开启） | `1`=应用启动时开启后台调度循环（约每 20 秒检查一次）；`0`=关闭自动触发（已保存的定时配置与页面「立即试跑一次」仍可使用） |

`.env` 配置示例（中文注释必须独立成行，严禁行尾加 `#`）：

```dotenv
# W35.11 批量直采后台定时调度器开关（容器默认 1 开启；0 关闭自动触发）
BULK_COLLECT_SCHEDULER_ENABLED=1
```

修改 `.env` 后执行 `./ctl.sh recreate app` 生效。

##### ② 定时规则与默认参数

- **执行时刻**：每日北京时间（`UTC+8`）执行，默认 `09:30`、`16:30` 两个时刻，可在页面增删为 `1~4` 个合法 `HH:MM` 时刻（自动去重排序）；
- **跨月自动推导规则（`month_strategy=auto_t_minus_1`）**：
  - 每月 **1 号**自动采集**上一个自然月**的完整月结数据（含 `1 月 1 日` 跨年推导至上年 `12 月`）；
  - 每月 **2 号至月底**自动采集**当月**数据（范围当月 1 号至昨日 T-1）；
- **默认区域与账号**：区域默认 `QY1201`；启用前须绑定当前租户有效的 BI / POS / EC 三项托管账号，定时配置仅保存托管账号 ID 引用，不落盘任何明文密码；
- **防重复与防重入**：同一天同一时刻槽位仅触发一次（持久化 `last_slot_key`，容器重启不重复触发）；若当前租户已有 `queued` / `running` 批量采集作业，本次跳过并记录 `skipped_running`，不并发叠加；
- **执行状态**：页面展示最近执行状态（`triggered` / `skipped_running` / `completed` / `partial_failed` / `failed` / `cancelled`）、最近执行时间（北京时间）、关联作业号与下次预计触发时间。

##### ③ 页面配置与接口

管理员登录 →「一键批量采集」→「定时自动采集」卡片 → 开启定时开关、选择 BI / POS / EC 托管账号与区域、设置每日执行时刻 → 点击「保存定时配置」；可点击「立即试跑一次」按当前规则立即触发一次采集。普通用户（`USER`）只读查看，不显示编辑与操作按钮。

定时配置接口（均强制 Bearer JWT；跨机只读 `X-API-Key` 访问一律返回 `401`）：

- `GET /api/v1/bulk-collect/schedule`：查看当前租户定时配置、调度器开关、最近状态与下次执行时间；
- `PUT /api/v1/bulk-collect/schedule`（仅 `ADMIN`）：保存定时配置，启用时校验三项托管账号归属当前租户且有效；
- `POST /api/v1/bulk-collect/schedule/run-now`（仅 `ADMIN`）：立即试跑一次；当前租户已有运行中作业时返回 `409`。

#### 2.4.8 【V1.1.3 / W35.12】批量直采双层容错重试、自动补采与完整批次过滤

V1.1.3 针对偶发网络抖动与下游拉取半成品批次风险完成双层容错加固（不改数据库表结构，严格保持 PG 24 表与 W35.10 只读 API Key 6 路由边界）：

- **单表递增退避重试**：单张报表默认尝试 **`3`** 次（`BULK_COLLECT_REPORT_MAX_ATTEMPTS=3`，范围 `1..5`），失败后按 **`5s -> 15s`** 递增退避（`BULK_COLLECT_RETRY_BACKOFF_SEC=5,15`），首试成功零等待；
- **批次部分失败（`partial_failed`）自动延迟补采**：生产编排 `docker-compose.prod.yml` 默认内置 `BULK_COLLECT_AUTO_RETRY_ROUNDS=2`、`BULK_COLLECT_AUTO_RETRY_DELAYS_SEC=60,180`，**沿用旧 `.env` 无损升级即可自动生效，无需手改 `.env`**；非人工中断结束为 `partial_failed` 时原地仅重采未成功项并累计耗时，网页端实时展示补采轮次并支持倒计时期间手动「立即重试失败项」或「取消自动补采」；
- **终态人工重试兜底**：`POST /api/v1/bulk-collect/jobs/{job_id}/retry`（`mode="failed_only"`）与前端重试按钮同步覆盖终态异常残留的 `pending` 报表（即所有 `status != "success"` 项）；
- **完整批次过滤接口**：`GET /api/v1/bulk-collect/latest` 新增查询参数 `complete_only=true`（Bearer JWT 与跨机只读 `X-API-Key` 均生效），仅返回 `completed` 且 `success == total`（24/24）且无待触发自动补采的完整批次，供下游（如 `RetailInsight-Agent`）安全跳过半成品批次。

| 环境变量 | 代码默认值 | `docker-compose*.yml` / `.env` 模板默认值 | 说明 |
| --- | --- | --- | --- |
| `BULK_COLLECT_REPORT_MAX_ATTEMPTS` | `3` | `3` | 单表最大尝试次数（范围 `1..5`） |
| `BULK_COLLECT_RETRY_BACKOFF_SEC` | `5,15` | `5,15` | 单表失败递增退避秒数（逗号分隔非负浮点数） |
| `BULK_COLLECT_AUTO_RETRY_ROUNDS` | `0`（避免影响单测确定性） | `2` | 批次 `partial_failed` 自动延迟补采最大轮数（范围 `0..5`） |
| `BULK_COLLECT_AUTO_RETRY_DELAYS_SEC` | `60,180` | `60,180` | 每轮自动延迟补采等待秒数（逗号分隔非负浮点数） |

`.env` 可选覆盖示例（无需手填即可按生产编排默认值生效；中文注释须单独成行，严禁行尾加 `#`）：

```dotenv
# W35.12 单表默认重试次数（默认 3，范围 1..5）
BULK_COLLECT_REPORT_MAX_ATTEMPTS=3
# W35.12 单表失败递增退避秒数（默认 5,15）
BULK_COLLECT_RETRY_BACKOFF_SEC=5,15
# W35.12 批次 partial_failed 自动延迟补采轮数（生产编排默认 2，设 0 关闭）
BULK_COLLECT_AUTO_RETRY_ROUNDS=2
# W35.12 批次自动延迟补采等待秒数（默认 60,180）
BULK_COLLECT_AUTO_RETRY_DELAYS_SEC=60,180
```

> 跨机下游拉取最新完整批次示例：
> ```bash
> curl -fsS -H "X-API-Key: <你的只读Key>" "http://<行者服务器IP>/api/v1/bulk-collect/latest?complete_only=true"
> ```

#### 2.4.9 【V1.1.4 / W35.13~W35.16】25 表扩展、通用补采、按月锚点清理与安全稳定性加固

V1.1.4 在保持 PostgreSQL 严格 `24` 表与 W35.10 只读 API Key `6` 路由边界不变的前提下，集中交付 4 项生产能力升级：

- **25 表扩展与历史批次「一键补采新增表」（W35.15 / W35.16）**：批量直采标准清单由 24 表扩展为 **25 表**（新增 `4409-券使用-开发门店及券类别`，FineReport v10 直采）；历史 `24/24` 清单 100% 向后兼容（`/latest?complete_only=true` 按批次自身 `total` 动态判定并额外核验目标文件在磁盘真实存在），并新增通用 `mode="missing_catalog"` 一键补采新增表能力（仅采集缺失新表，原地写入原目录更新清单，不重跑已成功旧表）；
- **按月留锚点 + 当月滚动窗口自动与手动预览磁盘清理（W35.13）**：生产编排 `docker-compose.prod.yml` 默认开启 `BULK_COLLECT_AUTO_CLEANUP_ENABLED=1`（当月留最新 `3` 份、每个历史月按 `(月份, 区域)` 双维锚点留最新 `1` 份、残缺/失败/已中断终态保留 `3` 天，**沿用旧 `.env` 无损升级自动生效，无需手改 `.env`**）；网页端提供「清理冗余批次」先干跑预览（`POST /api/v1/bulk-collect/cleanup`）再确认清理，严格保护运行/补采中批次与符号链接逃逸防护；
- **红队安全与稳定性加固（W35.14）**：修复浏览器池取消防信号量泄漏与断连自愈、`release()` 5s 超时防卡死；批量直采路由收敛 `async def` + `asyncio.to_thread` 卸载磁盘 I/O 与随机 `.tmp` 原子写；`resolve_batch_dir()` 强制 `batch_id` 末级隔离防覆写、登录取票即关页签并释放非 FineBI 浏览器 `context`（2GB `browser-farm` 内存瘦身）、同租户并发互斥 `409`；新增单批次总超时 `BULK_COLLECT_JOB_MAX_DURATION_SEC`（默认 `3600` 秒）、EC 下载 5 跳逐跳白名单校验与跨源剥离凭据；补齐**单表精准重采**（行内「重采」按钮）、跨年/1 号默认月份修复、**仅表头无数据行黄色预警（`EMPTY_DATA_ROWS`）**与只读 **`period_window`** 透出；
- **前端体验升级（W35.15 / W35.16）**：月份输入框兼容单数字自动补零（如 `2026-1` → `2026-01`）；切换历史终态批次默认折叠长清单（运行/补采自动展开）；「最近采集记录」支持收起/展开、按年份筛选与三态排序（默认目标月份倒序含同月按创建时间倒序）。

| 环境变量 | 代码默认值 | `docker-compose*.yml` / `.env` 模板默认值 | 说明 |
| --- | --- | --- | --- |
| `BULK_COLLECT_AUTO_CLEANUP_ENABLED` | `0`（避免污染单测） | `1`（开启） | `1`=每次完整批次完成后自动执行按月留锚点清理；`0`=关闭自动清理 |
| `BULK_COLLECT_KEEP_CURRENT_MONTH` | `3` | `3` | 当月（北京时间）按区域保留最新完整批次份数（范围 `1..30`） |
| `BULK_COLLECT_KEEP_HISTORY_MONTH` | `1` | `1` | 每个历史自然月按区域保留最新完整批次份数（范围 `1..12`） |
| `BULK_COLLECT_INCOMPLETE_TTL_DAYS` | `3` | `3` | 残缺/失败/已中断终态批次保留天数（范围 `0..90`） |
| `BULK_COLLECT_JOB_MAX_DURATION_SEC` | `3600` | `3600` | 单批次批量直采总超时秒数（范围 `30..86400`） |

`.env` 可选覆盖示例（无需手填即可按生产编排默认值生效；中文注释须单独成行，严禁行尾加 `#`）：

```dotenv
# W35.13 批量直采完成后自动清理冗余批次开关（生产编排默认 1 开启，设 0 关闭）
BULK_COLLECT_AUTO_CLEANUP_ENABLED=1
# W35.13 当月按区域保留最新完整批次份数（默认 3）
BULK_COLLECT_KEEP_CURRENT_MONTH=3
# W35.13 历史月按区域保留最新完整批次份数（默认 1）
BULK_COLLECT_KEEP_HISTORY_MONTH=1
# W35.13 残缺/失败/已中断终态批次保留天数（默认 3）
BULK_COLLECT_INCOMPLETE_TTL_DAYS=3
# W35.14 单批次采集总超时秒数（默认 3600）
BULK_COLLECT_JOB_MAX_DURATION_SEC=3600
```

#### 2.4.10 【V1.1.5 / W35.17】无数据表黄标预警外显与原生串行「一键补采全部缺失月」

V1.1.5 无需新增或修改任何 `.env` 环境变量，不改动 PostgreSQL 既有 `24` 张表结构，严格保留 W35.10 只读 `X-API-Key` 的 `6` 路由最小权限边界，新增两项生产运维能力：

- **历史列表与详情顶部外显黄色 `N 表无数据` 预警徽章**：`GET /api/v1/bulk-collect/jobs` 与批次详情接口新增只读字段 `empty_data_count` / `empty_data_reports`（统计 `status == "success"` 且 `data_warning == "EMPTY_DATA_ROWS"` 的报表，兼容历史旧清单 `row_count <= 1`）；前端在「最近采集记录」折叠行与「采集进度」头部直接外显黄色 **`N 表无数据`** 徽章，鼠标悬浮可查看具体仅表头无数据行的报表中文名，无需展开 25 表长清单即可发现空表异常。
- **原生后端串行队列「一键补采全部缺失月」**：
  - 新增 3 个受 **Bearer JWT + `PERM_TASK_CREATE`** 保护的接口（**严禁只读 `X-API-Key` 访问，一律返回 `401`**）：
    - `POST /api/v1/bulk-collect/backfill-missing-all`：自动扫描当前租户（非 `ADMIN` 严格仅限本人作业）全部终态历史记录，按 `(月份, 区域)` 去重并跳过已满表月份，其余缺失月按月份倒序组成串行队列逐月执行 `mode="missing_catalog"` 补采，严格保护 2GB `browser-farm` 内存不并发拉起多个浏览器（单月失败记录错误并继续下一月，自动清除单月延迟重试定时器避免冲突）；
    - `GET /api/v1/bulk-collect/backfill-missing-all/status`：实时追踪队列进度（`running`、`total`、`completed_count`、`failed_count`、`cancelled_count`、`pending_count`、`current_month`、`current_job_id` 与逐月明细）；
    - `POST /api/v1/bulk-collect/backfill-missing-all/cancel`：随时中止队列并同步向当前在跑月份发送取消信号（服务停机时亦自动安全取消）。
  - 页面「最近采集记录」标题栏提供 **「一键补采全部缺失月（N 个月）」** 按钮，运行期间展示串行进度条与 **「中止队列」** 按钮。

#### 2.4.11 当前内网演示环境实测口径（可按需覆盖）

```dotenv
# 仅 TUN 代理 Fake-IP（198.18.0.0/15）环境开启；直连保持 0
ALLOW_PROXY_FAKE_IP=0
# 演示环境如需不限批量行数/费用与延长长任务浏览器会话存活时间，可按需覆盖：
# BATCH_MAX_ROWS=0
# BATCH_MAX_COST_RMB=0.0000
# BROWSER_SESSION_MAX_AGE_SEC=14400
# 关闭深度思考以提速（模型不支持时网关自动降级）：
# LLM_DISABLE_THINKING=1
```

#### 2.4.12 让配置生效

```bash
# 只 restart 不会重读 .env，必须重建对应容器
./ctl.sh recreate app
# 若修改了 NGINX_CLIENT_MAX_BODY_MB 或 NGINX_HTTP_PORT，须重建 nginx：
./ctl.sh recreate nginx
# 或一次性重建全部服务（不触发 build）：
docker compose -f docker-compose.prod.yml up -d --force-recreate --no-build
```

### 2.5 首次账号初始化与快捷登录卡片（对齐 BidGuard-Agent）

`install.sh` 在健康检查通过后会自动创建/核对两个账号，不需要手工执行 seed：

- `admin1`（ADMIN，管理员，登录页默认预填账号）
- `op1`（USER，普通用户）

环境变量已拆分独立并**与 `MODEL_ENV=prod` 解耦**（修改 `.env` 后执行 `./ctl.sh recreate app` 即生效）：

- `ADMIN_INITIAL_PASSWORD`：用于首次初始化 `admin1`/`op1` 账号密码（兼容旧键 `DEMO_LOGIN_PASSWORD`）；缺失或少于 8 位时自动生成 16 位随机密码并写回 `.env`；
- `SHOW_DEMO_LOGIN`：`1`=在登录页展示 `admin1`/`op1` 一键登录卡片（仅建议内网验收/演示）；`0`=隐藏卡片仅保留账号密码表单（`./install.sh --prod` 自动置 `0`）；
- `DEMO_LOGIN_TENANT_ID`：固定绑定租户（默认 `tenant_a`）。

> 安全提示：快捷登录卡片仅依赖服务端 `.env` 开关与真实 `scrypt` 校验（前端与接口均不暴露密码）。若部署到公网或正式生产环境，请务必使用 `./install.sh --prod` 或在 `.env` 中设 `SHOW_DEMO_LOGIN=0` 后执行 `./ctl.sh recreate app`。

如果已部署过且需要重置密码，直接编辑 `.env` 中的 `ADMIN_INITIAL_PASSWORD` 后执行：

```bash
cd /root/weboperon-deploy-1.1.5
./install.sh --reset-password --skip-checksum --skip-load
```

或手动执行 seed：

```bash
cd /root/weboperon-deploy-1.1.5
docker compose -f docker-compose.prod.yml exec -T \
  -e DEMO_LOGIN_TENANT_ID=tenant_a \
  -e ADMIN_INITIAL_PASSWORD='<新密码，至少 8 位>' \
  app python scripts/seed_dev_accounts.py --reset
```

> 无需再临时注入 `MODEL_ENV=demo`；账号密码表单登录时默认需输入验证码并勾选协议（`LOGIN_CAPTCHA_REQUIRED=1` / `LOGIN_AGREEMENT_REQUIRED=1`），租户默认 `tenant_a`。

### 2.6 验收五连

```bash
cd /root/weboperon-deploy-1.1.5

# ① 五个容器均 Up / healthy，且镜像 tag 均为 1.1.5（app / browser-farm / nginx）
./ctl.sh status

# ② 健康探针：status=ok、database=ok、db_dialect=postgresql、version=1.1.5
curl -fsS http://127.0.0.1/health

# ③ 启动日志无报错（重点看 app 与 browser-farm）
docker compose -f docker-compose.prod.yml logs --tail=120 app browser-farm

# ④ 浏览器访问 http://<服务器IP>（改端口则加 :端口）：
#    登录 -> 允许访问的网站 -> 下发任务 / 一键采集（25 表批量直采）-> 实时画面 -> 提交前人工确认 -> 审计时间轴

# ⑤ 上传、跨机只读 Key（若已启用）与重启自启验证：
#    上传接近 200MB 附件不返回 413；
#    重启服务器后确认五容器自动拉起（restart: unless-stopped）。
```

---

## 三、日常运维、无损升级、旧卷迁移与 3 分钟快速回退

### 3.1 `./ctl.sh` 常用子命令与数据备份

`./ctl.sh` 在未显式设置 `COMPOSE_FILE` 时，会优先探测当前目录的 `docker-compose.prod.yml`，否则回落 `docker-compose.yml`：

| 命令 | 说明 |
| --- | --- |
| `./ctl.sh status` | 查看五容器运行与健康状态 |
| `./ctl.sh health` | 打印容器状态并请求 `/health`（含 `version`） |
| `./ctl.sh logs [服务名]` | 跟踪容器日志（默认 `app`，可选 `postgres`/`redis`/`browser-farm`/`nginx`） |
| `./ctl.sh restart [服务名]` | 重启单个容器（不重读 `.env` 变更） |
| `./ctl.sh recreate [服务名]` | 修改 `.env` 后重建并应用新环境变量（默认 `app`） |
| `./ctl.sh up` | 离线启动全部服务（`up -d --no-build`） |
| `./ctl.sh down` | 停止并移除容器（保留 `./data/` 绑定目录数据） |
| `./ctl.sh backup` | 导出 PostgreSQL 全量 SQL 备份文件 |

```bash
# 额外归档全量业务目录与 .env（.env 含密钥，注意收紧备份权限）
mkdir -p /opt/backup
tar czf /opt/backup/weboperon-data-$(date +%F).tgz data .env
chmod 600 /opt/backup/weboperon-data-$(date +%F).tgz
```

### 3.2 常规换目录无损升级（以 `1.1.4 -> 1.1.5` 为例，保留旧 `.env` 与 `./data/`）

适用场景：旧目录已采用 `./data/pgdata` + `./data/app-data` 绑定目录挂载（如 `10.0.2.103` 上的 `weboperon-deploy-1.1.4`），升级至 `weboperon-deploy-1.1.5`。

```bash
OLD_DIR="/root/weboperon-deploy-1.1.4"
NEW_TAR="/root/weboperon-deploy-1.1.5.tar.gz"
NEW_DIR="/root/weboperon-deploy-1.1.5"

# 1. 在旧目录做一次逻辑备份并优雅停机（确保 PG 数据页落盘一致）
cd "${OLD_DIR}"
./ctl.sh backup
./ctl.sh down

# 2. 解压新版部署包（与旧目录平级，切勿覆盖旧目录以便随时回退）
cd /root
tar -xzf "${NEW_TAR}"

# 3. 带权限完整复制 .env 与 ./data/（-a 保留 postgres uid 70 与 app uid 10001；若旧目录有 docker-compose.override.yml 一并复制）
cp -a "${OLD_DIR}/.env" "${NEW_DIR}/.env"
mkdir -p "${NEW_DIR}/data"
cp -a "${OLD_DIR}/data/." "${NEW_DIR}/data/"

# 4. 【说明】V1.1.5（W35.17）不新增环境变量、不改动数据库表结构，沿用旧 .env 无损升级即可直接生效；
#    升级后历史记录直接外显「N 表无数据」黄色预警徽章，并可点击「一键补采全部缺失月」按月串行补齐 25/25；
#    如旧目录曾修改过 config/*.yaml，请按需 diff 合并至 ${NEW_DIR}/config/

# 5. 在新目录启动（自动校验 SHA256SUMS、加载 1.1.5 镜像、启动并核对 /health version=1.1.5）
cd "${NEW_DIR}"
chmod +x install.sh ctl.sh
./install.sh

# 6. 验证服务状态、版本与历史数据
./ctl.sh health
```

> **提示**：旧目录与旧离线包建议观察确认数日（历史任务、托管凭证、批量直采历史清单与审计链核验均正常）后再按需归档清理。

### 3.3 一次性迁移：旧版 v1.0.0 命名卷迁入绑定目录

适用场景：服务器仍在运行旧版 `docker-compose.prod.yml`（数据库位于 Docker 命名卷 `weboperon_pgdata`，应用文件位于 `./data/{audit_frames,uploads,distilled_scripts}`）。

> **严禁**跳过停机步骤直接复制运行中的 PG 数据目录，否则可能导致数据页不一致。

```bash
OLD_DIR="/root/weboperon-deploy-old"
NEW_DIR="/root/weboperon-deploy-1.1.5"

# 1. 确认旧命名卷名称（通常为 weboperon_pgdata 或 <项目名>_weboperon_pgdata）
docker volume ls | grep pgdata
PG_VOL="weboperon_pgdata"   # 如实际名称不同，请按上一行输出替换

# 2. 停机前做一份 SQL 逻辑备份（双保险）
cd "${OLD_DIR}"
./ctl.sh backup
docker compose -f docker-compose.prod.yml down

# 3. 解压新版部署包并复制 .env
cd /root
tar -xzf weboperon-deploy-1.1.5.tar.gz
cp -a "${OLD_DIR}/.env" "${NEW_DIR}/.env"

# 4. 初始化新数据目录结构
mkdir -p "${NEW_DIR}/data/pgdata" "${NEW_DIR}/data/redis-data" \
         "${NEW_DIR}/data/app-data/audit_frames" \
         "${NEW_DIR}/data/app-data/uploads" \
         "${NEW_DIR}/data/app-data/distilled_scripts"

# 5. 将旧命名卷中的 PostgreSQL 数据完整拷入 ./data/pgdata（-a 保留 uid 70 权限）
docker run --rm \
  -v "${PG_VOL}:/src:ro" \
  -v "${NEW_DIR}/data/pgdata:/dst" \
  postgres:16.8-alpine sh -c "cp -a /src/. /dst/"

# 6. 将旧应用文件迁入 ./data/app-data（严禁碰 ./data/pgdata！）
for sub in audit_frames uploads distilled_scripts downloads; do
  if [ -d "${OLD_DIR}/data/${sub}" ]; then
    mkdir -p "${NEW_DIR}/data/app-data/${sub}"
    cp -a "${OLD_DIR}/data/${sub}/." "${NEW_DIR}/data/app-data/${sub}/"
  fi
done
chown -R 10001:10001 "${NEW_DIR}/data/app-data"

# 7. 启动新版并核验 /health（含 version）、表数量（严格 24 表）与历史业务
cd "${NEW_DIR}"
chmod +x install.sh ctl.sh
./install.sh
./ctl.sh health
docker compose -f docker-compose.prod.yml exec -T postgres \
  psql -U "$(grep '^POSTGRES_USER=' .env | cut -d= -f2- | sed 's/^$/weboperon/')" \
       -d "$(grep '^POSTGRES_DB=' .env | cut -d= -f2- | sed 's/^$/weboperon/')" \
       -c "SELECT table_schema, count(*) FROM information_schema.tables WHERE table_schema IN ('backend','audit','vault','scripts') GROUP BY 1 ORDER BY 1;"

# 8. 确认所有历史数据、凭证与审计链核验无误后（建议观察数日），再按需清理旧命名卷
# docker volume rm "${PG_VOL}"
```

### 3.4 3 分钟快速回退 SOP

升级后若发现异常（如健康检查失败、接口报错或版本不符），立即按以下步骤回退到升级前保留的旧目录：

```bash
NEW_DIR="/root/weboperon-deploy-1.1.5"
OLD_DIR="/root/weboperon-deploy-1.1.4"

# 1. 停止新版容器（不删除任何数据）
cd "${NEW_DIR}"
./ctl.sh down

# 2. 切回旧目录直接拉起（旧镜像仍在宿主机 Docker 缓存中，旧数据目录未被破坏）
cd "${OLD_DIR}"
./ctl.sh up

# 3. 验证健康状态与回退版本
./ctl.sh health
./ctl.sh logs app
```

- **若新版曾执行不可逆数据库迁移且旧版无法启动**：在旧目录先清空新版数据后，使用升级前 `./ctl.sh backup` 生成的 SQL 备份恢复（按 `./ctl.sh backup` 结束时打印的恢复命令导入）。
- **若是从命名卷一次性迁移失败需要回退**：停掉 `${NEW_DIR}` 后直接回 `${OLD_DIR}` 启动即可，原命名卷 `weboperon_pgdata` 全程未被修改或删除。

### 3.5 数据归属、修改密码与测试机彻底重装

#### A. 数据归属与禁止事项

- 当前版本（W33 起）所有数据均位于部署目录 `./data/`（`./data/pgdata` + `./data/redis-data` + `./data/app-data`）；旧版 v1.0.0 早期包数据库位于命名卷 `weboperon_pgdata`。
- **严禁**对 `./data/pgdata` 执行 `chown -R 10001:10001`，否则 PostgreSQL 容器因权限异常无法启动；仅对 `./data/app-data` 执行 `chown -R 10001:10001`。
- **禁止**在生产环境误执行 `rm -rf ./data/` 或旧版上的 `docker compose down -v`。
- PostgreSQL 大版本固定 `16`；升级包不得跨大版本直接复用物理数据目录。

#### B. 修改网页登录密码（`ADMIN_INITIAL_PASSWORD`）

用户密码以 `scrypt` 哈希存在 PostgreSQL 中，**只改 `.env` 不会同步覆盖数据库**；开启 `SHOW_DEMO_LOGIN=1` 时，若只改 `.env` 没重置库，点快捷登录卡片会报 `401 演示账号未就绪或密码不匹配`。

1. 推荐：登录网页后直接在界面右上角自助改密或由管理员在「用户管理」中重置；
2. 命令行按 `.env` 同步重置 `admin1` / `op1`：先改 `.env` 中的 `ADMIN_INITIAL_PASSWORD`，再执行：
   ```bash
   cd /root/weboperon-deploy-1.1.5
   ./install.sh --reset-password --skip-checksum --skip-load
   ```

#### C. 修改数据库密码（`POSTGRES_PASSWORD`）

PostgreSQL 官方镜像只在 **`./data/pgdata` 第一次初始化**时读取 `POSTGRES_PASSWORD`，已有库时只改 `.env` 不会生效。

- **正式机保数据改密**：先在数据库里改密，再改 `.env` 中的 `POSTGRES_PASSWORD`，最后执行 `./ctl.sh recreate app`：
  ```bash
  docker compose -f docker-compose.prod.yml exec postgres \
    psql -U weboperon -d weboperon -c "ALTER USER weboperon WITH PASSWORD '<新密码>';"
  ```

#### D. 测试机彻底清库重装（会清空全部数据，仅限测试环境）

```bash
cd /root/weboperon-deploy-1.1.5
./ctl.sh down
rm -rf ./data/pgdata ./data/redis-data ./data/app-data
# 如需同时固定初始登录密码，此时编辑 .env 中的 ADMIN_INITIAL_PASSWORD
./install.sh --skip-checksum --skip-load
```

---

## 四、常见问题速查

| 症状 | 原因 | 解法 |
| --- | --- | --- |
| `docker compose up` 试图 build / 报 Dockerfile 不存在 | 离线包只带镜像，没有构建上下文 | 用 `--no-build`，或直接执行 `./install.sh` / `./ctl.sh up` |
| 改了 `.env` 不生效（如 `SHOW_DEMO_LOGIN`、`BULK_COLLECT_*`、`MODEL_ENV`） | 只执行了 `restart` 未重建容器 | 执行 `./ctl.sh recreate app`（改 Nginx 体积/端口时执行 `./ctl.sh recreate nginx`） |
| `.env` 某变量解析异常 / 数值报错 / `X-API-Key` 校验失败 | 在 `KEY=VALUE` 行尾误加了 `# 注释` 或多了引号/空格 | 将所有中文注释单独成行写在变量上方，值不加引号、无行尾 `#`，再 `./ctl.sh recreate app` |
| `postgres` 启动报 `initdb: directory ... exists but is not empty` 或权限拒绝 | 误对 `./data/pgdata` 执行了 `chown -R 10001:10001` | `./data/pgdata` 须保持 Postgres Alpine uid `70:70`，仅对 `./data/app-data` 执行 `chown -R 10001:10001` |
| 上传返回 `413` | `NGINX_CLIENT_MAX_BODY_MB` 小于 `MAX_UPLOAD_FILE_MB + 5` | 调大 `.env`（默认 `200` / `410`）后执行 `./ctl.sh recreate nginx` |
| 登录页空白 / 接口全部 CORS 失败 | `CORS_ALLOWED_ORIGINS` 仍是 `127.0.0.1` | 改成 `http://<服务器IP>[:端口]` 后执行 `./ctl.sh recreate app` |
| 浏览器/脚本调用 `/api/v1/auth/login` 报验证码或协议缺失 | `LOGIN_CAPTCHA_REQUIRED=1` / `LOGIN_AGREEMENT_REQUIRED=1` | 浏览器正常勾选；脚本直调登录需先取验证码并传 `agreement_accepted=true`；下游跨机拉取批量直采结果请改用 `X-API-Key`（见 2.4.6） |
| 跨机调用批量直采接口返回 `401` | 未配置 `BULK_COLLECT_READ_API_KEY`、Key 不一致、或访问了 6 个只读接口以外的路由（如 `POST /jobs`、`GET /catalog`） | 确认 `.env` 已配置且已 `./ctl.sh recreate app`，核对请求头 `X-API-Key` 与 6 路由白名单 |
| 跨机调用 `X-API-Key` 查询批次返回 `404` | `BULK_COLLECT_READ_API_TENANT_ID` 与作业所属租户不一致，或该租户尚无已完成批次 | 核对 `.env` 中 `BULK_COLLECT_READ_API_TENANT_ID`（默认 `tenant_a`） |
| 弱网/跨机房批量直采出现 BI/POS/EC 登录超时 | 三系统并发或 FineBI 3 并发在低带宽线路下互相抢占 | 临时在 `.env` 将 `BULK_COLLECT_SERIAL_SYSTEMS=1`、`BULK_COLLECT_FINEBI_CONCURRENCY=1` 后 `./ctl.sh recreate app` |
| 任务一直排队 | 浏览器席位已满或 `browser-farm` 不健康 | 看 `./ctl.sh status` 与 `./ctl.sh logs browser-farm`；按内存调大 `BROWSER_POOL_MAX_SESSIONS` |
| 任务卡在提交前确认 | 审批人角色/双人复核策略限制，或确认单过期 | 换有权限的审批人；过期后系统重签，禁止重放旧确认 |
| 模型调用超时 / 401 | `MODEL_ENV`、网关地址、Key 或出网策略不对 | 核对 `.env`、`./config/models.yaml` 与网关连通性；修改 `models.yaml` 后 `./ctl.sh restart app` 即生效 |
| `FATAL: password authentication failed for user "weboperon"` | 沿用了旧 `./data/pgdata`（或旧命名卷）但生成了新随机 `POSTGRES_PASSWORD` | 保数据则还原旧 `.env` 口令或用 `ALTER USER` 改库；测试机则按 3.5 D 清库重装 |
| 点快捷登录卡片报 `401 演示账号未就绪或密码不匹配` | 只改了 `.env` 的 `ADMIN_INITIAL_PASSWORD`，未同步重置库内 `scrypt` 哈希 | 执行 `./install.sh --reset-password --skip-checksum --skip-load` |
| 升级后 `/health` 的 `version` 与安装包不符或仍是旧版代码 | 只执行了 `restart` 未加载新镜像或未重建容器 | 重新运行新目录 `./install.sh`，核对 `./ctl.sh health` 输出 `version` 与镜像 tag |
| 服务器时间快/慢几分钟 | 最小化 Debian 未启用 NTP | 按一.4 安装 `systemd-timesyncd`，确认 `System clock synchronized: yes` |
| 80 端口被占 | 本机已有其他 Web 服务（如系统 Nginx） | 安装时传 `--port 8090` 或修改 `.env` 的 `NGINX_HTTP_PORT` 后重建 `nginx` |

---

## 五、在 ESXi 上创建新虚拟机（参考公司 `10.0.2.13` 环境）

> ESXi 管理台：`https://10.0.2.13`（账号找管理员；公司业务网段 `10.0.2.0/24`，网关 `10.0.2.1`）。开新机前先检查存储余量；服务器按独立 IP 分配，行者默认使用 80。

### 5.1 路线 A：克隆现有虚拟机（推荐，5 分钟）

1. ESXi 网页 → 虚拟机 → 右键一台已装好 Docker 的模板机 → **克隆** → 填新名称（如 `agent-weboperon`）→ 完成。
2. 开机 → 控制台登录 → 改 IP，避免与现有机器冲突：
   ```bash
   nano /etc/network/interfaces        # 修改 address 为新 IP，网关 10.0.2.1 不动
   systemctl restart networking
   ```
3. 工作机 `ping 新IP` 通后，直接跳到本手册**第二章**部署离线包（Docker 已随克隆带过来，第一章可跳过；顺手 `docker --version` 确认）。

### 5.2 路线 B：全新安装 Debian 12

1. **传镜像**：Debian 12 官方 ISO 上传到 ESXi 数据存储。
2. **创建虚拟机**：Linux / Debian 12（64 位）；**引导选项选 BIOS，不要选 EFI**；CPU ≥4 核、内存 ≥8GB、硬盘 ≥50GB；CD/DVD 挂载 ISO 并勾选“连接”。
3. **装系统**：语言中文 → 主机名自拟 → 网络选“暂不配置” → root 密码 → 磁盘“使用整个磁盘” → 软件只勾 **SSH 服务 + 标准工具** → 重启。
4. **配网络与 SSH**：
   ```bash
   nano /etc/network/interfaces        # auto ens192 / iface ens192 inet static
                                       # address 新IP/24  gateway 10.0.2.1
   nano /etc/resolv.conf               # nameserver 223.5.5.5
   systemctl restart networking

   nano /etc/ssh/sshd_config           # PermitRootLogin yes、PasswordAuthentication yes
   systemctl restart sshd
   ```
5. **验证**：工作机 `ping 新IP`、`ssh root@新IP` 能登录。
6. **接本手册**：第〇章摸底 → 第一章裸机初始化 → 第二章离线部署。
