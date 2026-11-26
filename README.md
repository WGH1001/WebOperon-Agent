# 行者 WebOperon-Agent · 跨系统视觉自主执行数字员工平台

面向无开放 API 的企业外部与内部 Web 系统，提供「**任务下发 + 操作直播 + 人工放行**」三画面人机协同执行平台：

- **LLM-First 感知 + 确定性沙盒验证**：AXTree 无障碍树主通道（默认 `DeepSeek-V4.1-Flash`）+ 按需 ROI 局部裁剪 SoM 视觉辅通道 + 轨迹蒸馏 0-Token 回放 + 夜间低谷 `DeepSeek` 半价批量路由 + 校验错误自动回灌自愈。
- **不可绕过安全底座**：Credential Vault 凭证内存盲填、域名白名单门禁、L3 不可逆提交/支付/删除物理拦截与 `Decimal` 反读对账、严禁破解验证码。
- **全量规划与里程碑**：详见 [docs/cards/00-全量串行任务卡总览与里程碑依赖.md](docs/cards/00-全量串行任务卡总览与里程碑依赖.md)。

## 快速测试

```powershell
.venv\Scripts\python.exe -m pytest tests/ -q --tb=short
```
