# NewAPI 原生登录审计核实

核实日期：2026-11-29。结论：NewAPI 已原生记录成功登录的账号、时间、IP、登录方式和 User-Agent。为这些字段额外部署 HTML 注入、浏览器脚本和反向代理探针属于重复实现，应改为只读接入原生审计来源。

## 已确认的来源

| 版本能力 | 原生来源 | 字段与含义 |
| --- | --- | --- |
| 较早的登录审计 | 日志库 `logs`，`type=7` | `user_id`、`username`、`created_at`、`ip`；`other` JSON 内含 `login_method`、`user_agent`、`op.action=login` |
| 当前独立审计 | 日志库 `audit_logs`，`category=login` | 上述身份、时间和 IP，加顶层 `user_agent`、`event_id`、`success`、`request_id`；`other.login_method` 表示登录方式 |
| 当前登录会话 | 主库 `user_sessions` | 当前/已撤销会话的 IP、User-Agent、登录方式、最后活跃和到期时间；不是完整登录历史的替代品 |

`LogTypeLogin` 的值为 **7，不是 8**。原生登录审计由完成登录响应的公共路径无条件调用，对所有用户启用，仅记录成功；无需单独启用“消费日志”开关。[1][2][3]

记录经 `LOG_DB` 写入：设置独立 `LOG_SQL_DSN` 时在日志库，否则沿用主库。当前 `MigrateAuditLogs()` 只创建/迁移独立表，没有把历史 `logs.type=7` 自动搬到新表；接入时应探测实际表/列，并保留读取旧日志的兼容路径，不能仅按版本号推测数据存在。[2][4]

当前管理员接口为 `GET /api/audit?category=login`，需管理员身份与 `audit.read` 权限；`GET /api/audit/self` 仅返回当前账号。接口分页字段为 `data.items`、`data.total`，支持用户名、时间范围、结果、分类等筛选。[5]

## 覆盖边界

- 成功的密码、Passkey、微信和通用 OAuth 登录均经过完成登录响应；需要二次验证的流程在最终完成后写审计，不把挑战阶段视为成功。登录方式保存在 `other.login_method`，`auth_method=session` 表示请求凭据类型，二者不能混用。[1][6]
- **没有失败登录审计**：密码或验证失败不会调用成功登录记录。不能把“没有审计”显示为没有失败尝试。[1]
- **没有独立注册 IP/设备审计**：密码 `Register()` 创建用户后直接成功返回，没有写入登录审计；OAuth 自动注册后的登录也只是登录记录，不能当成独立注册事件。管理员 `user.create` 操作的 IP 属于管理员，不能当作新用户注册 IP。[1][6]
- “设备信息”是原始 `User-Agent`，可用于展示浏览器和操作系统；不是 BrowserID、硬件标识或稳定设备指纹。原生字段中没有探针所采集的签名浏览器 ID、屏幕、时区等，不能以同一 UA 证明同一设备/同一人。[2][7]
- IP 直接采用 NewAPI 的 `c.ClientIP()`，其真实性依赖 NewAPI 现有可信代理配置；站长后台应显示原始来源，不能再次猜测或通过改变 NewAPI 配置修正历史。[1][2]

## 官方版本证据

通过 GitHub 官方 API 核实：当前 `main` 为 `04dfcbb7128982d78b63a2ecb15f6d20c7305f44`，提交时间 2026-11-27；最新发布 `v1.0.0-rc.52` 也指向该提交。[8]

原生登录审计在提交 `d0c4305a16d168e4e3863cae36ba17b91974af14`（2026-06-12）加入，初始写 `logs.type=7`；提交 `d8cb177440ceaae422d5bfd96c258d47af4e0f1d`（2026-09-06）新增 `audit_logs` 并将新登录事件改写到独立表。这里确认的是提交边界，未推断其最早发布标签。[3][9]

本地 `newapi源项目` 不是独立 Git 仓库：`git rev-parse --show-toplevel` 返回父工作区，不能用父仓库提交声称 NewAPI 版本。已检查本地 `controller/user.go:128-143,199-203,217-331`、`model/audit_log.go:24-45,74-80,130-134,251-262`、`model/log.go:90,210-220`、`model/main.go:235-242`、`router/api-router.go:320-321`，原生字段和写入方式与上述官方版本一致；部分文件全文不完全相同。

## 本项目调整依据

删除独立探针服务、HTML/JS 注入、外层 Nginx/宝塔自动改路由、探针密钥和签名回传，改为只读同步原生登录审计。根据随后明确的产品要求，同时删除注册 IP 来源、展示与关联内容；用户注册时间、邀请关系及其他非 IP 注册业务保持原意。登录历史来源明确标注；UA 展示浏览器/系统，不生成稳定设备标识，缺失的失败尝试不伪造。实际服务器版本、表结构和数据尚未连接核验，当前结论来自已检查的源码与官方历史。

## 主要来源

[1] [当前成功登录记录与注册处理](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/controller/user.go#L103-L213)

[2] [当前 AuditLog 模型、IP/UA 写入及 LOG_DB](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/model/audit_log.go#L24-L137)

[3] [首次加入登录审计的官方提交](https://github.com/QuantumNous/new-api/commit/d0c4305a16d168e4e3863cae36ba17b91974af14)

[4] [独立表迁移](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/model/audit_log.go#L249-L263)

[5] [审计查询控制器](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/controller/access_token.go#L345-L391)；[管理员和个人路由](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/router/api-router.go#L330-L331)

[6] [OAuth 登录公共入口](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/controller/oauth.go)；[Passkey 完成路径](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/controller/passkey.go)；[登录验证完成路径](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/controller/login_verification.go)

[7] [登录会话设备展示仅由 UA 解析](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/web/src/features/security/components/login-session-utils.ts#L24-L54)；[UserSession 模型](https://github.com/QuantumNous/new-api/blob/04dfcbb7128982d78b63a2ecb15f6d20c7305f44/model/user_session.go#L51-L55)

[8] [官方 main 提交 API](https://api.github.com/repos/QuantumNous/new-api/commits/main)；[最新发布 API](https://api.github.com/repos/QuantumNous/new-api/releases/latest)

[9] [独立审计表和新写入路径的官方提交](https://github.com/QuantumNous/new-api/commit/d8cb177440ceaae422d5bfd96c258d47af4e0f1d)
