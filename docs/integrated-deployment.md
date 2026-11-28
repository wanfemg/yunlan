# 集成运行与部署

站长后台与圈钱中心提供完整服务编排。登录 IP、登录方式和客户端 User-Agent
只读同步 NewAPI 原生审计，NewAPI 继续独立运行，无需探针、脚本注入或修改入口。
缺少数据库、上游或通知凭据时，服务就绪状态会保留未配置提示。

## Windows 本地运行

现有演示入口不变：

```powershell
.\Start-Demo.ps1
```

真实模式先在 `.env` 或系统连接页 `/system` 配置主数据库。系统连接页保存
`DATA_DIR/connections.json`（可由 `SITEADMIN_CONFIG_FILE` 指定），保存后的连接需重启生效；其中的值优先于环境变量。
`.env` 使用 `.env.example` 的键，启动器只解析文本，不执行其中的命令。
Windows 演示入口在项目 `data/connections.json` 保存待接入配置，但预览始终保持演示模式；
切换真实服务时先停止占用相同端口的演示进程，再使用下面的集成启动器。

```powershell
.\Start-Integrated.ps1
```

启动器会安装财务 SQL 驱动、构建 Go 后台并启动真实财务服务、Vite。
页面仍为 `http://127.0.0.1:5173/`。浏览器使用 NewAPI 站长账号密码登录；
生成的内部 API 令牌和机器密钥写入
`output/integrated-runtime/machine-secrets.json`，文件仅当前 Windows 用户可读写，
不会输出到终端。已有环境变量或 `.env` 中的密钥保持优先。
财务 SQLite 状态保存在 `DATA_DIR/finance/notifier.db`。
登录需要配置 `NEWAPI_UPSTREAM`。独立的 `NEWAPI_ADMIN_TOKEN`／ID 用于管理桥，
不是网页登录的必填凭据。HTTPS 反代部署设置 `SITEADMIN_COOKIE_SECURE=true`。
完整说明见 [站长账号登录](owner-login.md)。

登录审计使用日志数据库连接，未设置独立日志库时沿用主库。
支持当前 `audit_logs` 和历史 `logs.type=7`；无需额外启动进程或开放端口。
原生 User-Agent 用于客户端展示，不作为唯一设备标识；注册 IP 功能已移除。

使用构建后的前端，由 Go 提供静态页面：

```powershell
.\Start-Integrated.ps1 -WithoutFrontend
```

此时访问 `http://127.0.0.1:18080/`。`-SkipBuild` 复用已有构建，
`-SkipDependencies` 跳过财务 Python 依赖安装。
启动前发现端口被占用会明确退出，保留已有演示及其他进程。

停止本启动器创建的进程：

```powershell
.\Stop-Integrated.ps1
```

停止器核对进程 ID、启动时间、可执行文件与入口命令，避免停止已被复用的进程 ID。
日志与启动记录位于 `output/integrated-runtime/`。
`Start-Demo.ps1` 的演示进程属于另一套启动记录，集成停止器不停止演示进程。

## Docker Compose

Linux 主机使用远程安装入口：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/wanfemg/yunlan/main/install.sh)
```

已经检出源码时，在本目录执行 `bash deploy.sh`。
安装器创建 `.env` 并为 `ADMIN_TOKEN`、`FINANCE_PROXY_SECRET`
生成独立随机值，已有值保留。新装默认真实模式，演示需传入
`--demo`；已有保存模式保持。新装默认发布地址为
`0.0.0.0:18080`，通过服务器 IP 访问；同机反代可选 `127.0.0.1`，
已有安装保留原绑定。默认拉取已发布镜像，`--build` 使用当前源码构建。
密钥只保存在权限为 `600` 的 `.env`，没有额外财务登录口令。
安装器在全部常驻容器健康、网页、登录入口及正式数据库检查通过后才报告成功。
运行编排统一为安装目录中的 `.yunlan.runtime.yaml`，宝塔从文件导入时填写此路径。
旧双文件部署会迁移旧容器标签并重启本项目，保留数据卷；
初始化任务成功后自动移除，常驻编排只保留运行服务，避免宝塔将其误判为已停止。

两项常驻服务如下：

| 服务 | 地址 | 持久数据 |
| --- | --- | --- |
| `site-admin` | 宿主机 `0.0.0.0:18080`，已有绑定保留 | `site-admin-data` |
| `finance` | 共享网络空间内 `127.0.0.1:8765` | `finance-data` |

财务共享主后台网络空间，使机器认证保持在环回地址。前端继续通过 `/money`
嵌入财务；`/finance/` 及其 API 均经主后台代理。财务继承后台主数据库，后台配置文件
只读挂载到财务服务以同步运行模式，不在财务页面重复输入数据库密码。

开启真实模式时填写 `.env` 的 `APP_MODE=live`、主库连接及所需 NewAPI 管理桥。
在系统连接页保存配置后，同步重启相关进程：

```bash
docker compose -f .yunlan.runtime.yaml restart
```

后台域名反代目标为 `http://127.0.0.1:18080`。NewAPI 原入口保持原样。
登录审计通过数据库同步，调用 IP 仍来自使用日志；没有审计表、字段或读取权限时，
系统连接页明确显示不可用，不伪造成功登录、失败尝试或稳定设备标识。
旧版探针容器会在更新时作为废弃服务移除，已有数据卷不删除。
曾手工把 NewAPI 域名指向旧探针的安装，需要先将该手工反代恢复到原 NewAPI 上游。
更新程序不会猜测或改写现有入口。

新镜像统一以 UID/GID `10001` 访问数据卷。一次性 `initialize-data` 服务只为本项目
两项数据卷和明确的 `data/ip-intelligence` 目录设置所有者，不删除已有内容。
City/ASN 及代理情报从 `data/ip-intelligence` 挂载，不打包入镜像；后台需要写权限
才能完成版本更新、MMDB 导入和 active 指针切换。安装器拒绝该目录为符号链接。
保留 `.env`、后台和财务数据卷与 IP 情报目录即可恢复配置、审计及财务去重。

## 就绪与通知核对

`/api/health`、`/finance/healthz` 只检查对应 HTTP 服务存活，不代表真实业务来源已接通。

财务 `/finance/api/readiness` 沿用圈钱中心现有认证。返回：

- `source_ready`：实际执行只读 `SELECT 1` 的结果。
- `poller.running`、`reporter_running`：真实后台线程是否运行。
- `notifications.configured`、`signature_configured`：Webhook、加签密钥是否已配置。
- `notifications.external_delivery`：真实模式才允许外发。
- `notifications.delivery_verified`：当前通知配置对应的真实发送回执；新配置或最近失败不视为已验证。
- `notifications.last_success`、`last_error_at`：当前配置最近成功／失败的实际时间；就绪检查本身不发消息。

独立检查财务时，必须提供 `X-Siteadmin-Finance` 机器认证头；浏览器经主后台代理时
由后台自动添加该头。接口不返回数据库连接或通知密钥。

系统连接页的「NewAPI 登录审计」检查原生表结构与导入状态。
实际表和权限按服务器版本探测；原生审计只记录成功登录，不能用零记录表示没有失败尝试。

## 全局日志起点

在「系统连接 → 全局日志读取起点」选择服务器当前时间或自定义时间，再确认锁定。
该设置只能保存一次，后端拒绝修改或清除；起点立即影响概览、日志、任务、IP、
账号矩阵与风控中的日志数据，旧时间窗口返回空结果，不读取其他时间段替代。
起点不会删除 NewAPI 原始记录，也不改变用户注册日期、余额等非日志业务数据。

锁定保存在后台数据目录的 `connections.json.log-read-start.lock`，同时写入
`connections.json` 的顶层字段。备份和恢复时保留这两个文件；常规数据卷备份已包含它们。
普通连接保存、模式切换和服务重启不会解除锁定。

IP 日志同步和情报更新随真实后台自动运行，旧的关闭设置会被归一为开启。
仍可调整情报更新周期、下载代理与事件保留期限；停止当前导入任务不关闭后续自动调度。
账号矩阵按相同窗口联动用户详情、IP 事件与令牌，来源和证据强度分别显示；
共享出口只作为人工复核线索，相同 User-Agent 不建立同一设备关系。

圈钱中心设置页保存钉钉 Webhook、签名密钥、关键词和通知开关后，再使用原有
“测试通知”核验实际投递。首次订单轮询默认只登记历史状态，不自动补推历史消息。
失败投递按现有去重机制重试，日报周报按配置调度，演示模式不发送外部消息。
