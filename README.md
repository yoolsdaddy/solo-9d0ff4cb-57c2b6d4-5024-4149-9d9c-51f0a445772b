# TLS SNI 分流转发器（资产台 / 巡检台共用入口）

资产台与巡检台共用一个 HTTPS 入口，各自在后端独立完成 TLS 握手。入口本身
**不持有证书、不参与握手**，只做基于 `asyncio` 的 TCP 转发：读全 TLS
ClientHello，按其中的 SNI 选择后端，把已读到的字节原样重放，再双向转发。

## 架构与数据流

```
TLS 客户端
   │  TCP:443（一个共用入口）
   ▼
┌─────────────────────────── router（纯 TCP，无证书）──────────────────────────┐
│ 1. 逐块读取，按 TLS record / handshake 层重组 ClientHello（可跨多次读取、    │
│    多条 TLS record），仅解析出 SNI                                            │
│ 2. 按 SNI 查路由表；未配置域名 / 非法字节 / 超时 / 超预读额度 → 关闭并释放    │
│ 3. 连接后端，把全部预读字节原样重放，再双向转发（含背压与半关闭）             │
│    待分流连接共享一个可配置的预读内存额度；已进入转发的连接不再占用该额度      │
└───────────────────────────────────────────────────────────────────────────────┘
   │ SNI=asset.example.com      │ SNI=inspect.example.com
   ▼                            ▼
backend-asset:8443 (TLS)    backend-inspect:8443 (TLS)
   资产台 FastAPI               巡检台 FastAPI
   （TLS 握手在本服务完成）       （TLS 握手在本服务完成）
```

另有两个辅助组件：

- **admin（router 内置，:8081）**：仅提供 `GET /healthz`、`GET /stats` 的
  极简 JSON 端点，暴露预读额度、待分流连接和各类关闭计数。
- **console（演示台，:8000，纯 HTTP）**：FastAPI + `/docs`，在 Swagger UI 上
  一键触发真实握手、慢连接占额度、超额度拒绝、未配置域名四个实验。

## 目录结构

```
app/
  router/        SNI 路由器：tls.py（ClientHello/SNI 解析）、budget.py（共享额度）、
                 router.py（连接生命周期与双向转发）、admin.py、config.py、__main__.py
  backend/       两站共用的 FastAPI 应用；server.py 是带 TLS 元数据注入的 uvicorn 入口
  console/       演示台 FastAPI 应用
scripts/gen_certs.py   演示用 CA 与两张站点证书生成（仅限开发/演示）
deploy/          router.yaml（容器用）、router.local.yaml（本机自测用）
tests/           35 个测试：解析器单元、额度单元、真实 TLS 端到端、优雅停机
docker-compose.yml / Dockerfile / requirements.txt
```

## 用 Docker Compose 启动

```bash
docker compose up --build
# 共用 HTTPS 入口： https://localhost:8443
# 演示台 /docs：    http://localhost:8000/docs
# 路由器 admin：    容器内 http://router:8081/stats
```

容器镜像在构建时自动生成演示 CA 与两张站点证书（`/srv/certs`）。两个后端
分别用自己的证书启动 uvicorn TLS；路由器只做 TCP 转发。可用环境变量
`ROUTER_PUBLISH_PORT`、`CONSOLE_PUBLISH_PORT` 改宿主端口。

路由与额度在 `deploy/router.yaml` 配置（也支持环境变量覆盖，见
`app/router/config.py`）：

```yaml
listen: 0.0.0.0:443
pre_read_budget_bytes: 16384          # 待分流连接共享的预读内存上限
client_hello_timeout_seconds: 5       # ClientHello 超时即关闭并释放额度
shutdown_grace_seconds: 8             # SIGTERM 后转发连接的最长收尾等待
routes:
  asset.example.com: backend-asset:8443
  inspect.example.com: backend-inspect:8443
```

## 关键设计点

- **增量重组，不赌一次读完**：`ClientHelloReader` 保留所有原始字节，用偏移
  逐条消费 TLS record，再拼接 handshake fragment。ClientHello 拆成一字节一
  读、或拆进多条 record 都能得到同样的 SNI，且 `take_record_bytes()` 取回的
  重放字节与客户端实际发送逐字节一致（含 ClientHello 之后的尾随字节）。
- **共享预读额度，按真实字节计费**：每读到一块先 `reserve(len(chunk))`，
  连接无论因毕业（进入转发）、超时、非法、无路由还是超限而结束，都在
  `finally` 里按实际占用 `release`。额度不足的新连接立即关闭并计入
  `rejected_total`，不排队，慢客户端不会拖死快客户端。
- **毕业即脱钩**：连接选中后端并重放后即转为普通双向转发，预读额度立刻归还，
  后续吞吐不受预读上限影响。
- **转发健壮性**：`drain()` 自然传递背压；单方向 EOF 半关闭下游；SSL 传输
  不支持 `write_eof`、对端已消失等情况都被抑制，不影响另一方向收尾。
- **优雅停机（SIGTERM/SIGINT）**：收到信号立即关闭监听套接字、停止接入；
  尚未毕业（仍在预读/连后端）的连接被取消并立刻归还预读额度；已在双向转发
  的连接继续收发，一侧半关闭后另一侧仍可把剩余数据传完。所有转发连接清完即
  退出；超过 `shutdown_grace_seconds` 仍未结束的连接被强制关闭，保证进程在
  Docker `SIGKILL`（compose 配置为 15s 宽限）之前自行退出。停机全程 admin
  保持可用，`/stats` 的 `shutdown` 与 `forwarding_count` 字段实时反映剩余
  转发连接数（演示台 `/docs` 的 `/router/stats` 同源代理该 JSON）。
- **明确拒绝**：非 handshake 的首条 record、SSLv2 旧式 ClientHello、首条
  handshake 不是 ClientHello、超长 record、扩展越界等结构性错误直接关连接。

## 演示台实验（/docs）

| 端点 | 作用 |
| --- | --- |
| `GET /demo/handshake?sni=...` | 经路由器发起**真实 TLS 握手**并请求后端，返回客户端与后端两侧看到的 TLS 版本/密码套件/身份 |
| `GET /demo/slow?hold_seconds=3` | 把 ClientHello 切成小块慢速发送，展示待分流期间预读额度逐字节增长、关闭后立即归零 |
| `GET /demo/overflow?connections=10&payload_bytes=6144` | 用“声明大分片、只传部分载荷”的 TLS record 压满共享额度，展示超额连接被立即关闭并计数、释放后额度归零 |
| `GET /demo/unroutable?sni=unknown.example.net` | 完整 ClientHello 但 SNI 无路由，路由器静默关闭 |
| `GET /router/stats` | 代理 router admin 的实时 JSON，含 `forwarding_count`、`forwarding_connections` 与 `shutdown`（停机进度/剩余转发连接） |

## 本机自测（无 Docker 时的等价流程）

```bash
# 1) 生成证书
python3 scripts/gen_certs.py certs
# 2) 启动两个 TLS 后端（见 backend/server.py 所需环境变量）
SERVICE_NAME=asset   BACKEND_PORT=19001 TLS_KEYFILE=certs/asset/server.key   TLS_CERTFILE=certs/asset/server.crt   python3 -m backend.server
SERVICE_NAME=inspect BACKEND_PORT=19002 TLS_KEYFILE=certs/inspect/server.key TLS_CERTFILE=certs/inspect/server.crt python3 -m backend.server
# 3) 启动路由器与演示台（工作目录 app/，PYTHONPATH 含 app/）
python3 -m router --config ../deploy/router.local.yaml
ROUTER_HOST=127.0.0.1 ROUTER_PORT=18443 ADMIN_URL=http://127.0.0.1:18081 \
  python3 -m uvicorn console.app:app --host 127.0.0.1 --port 18000
# 4) 测试
pytest -q
```

## 实测结果（本机，Python 3.11 + OpenSSL 3.0）

`pytest -q`：**35 passed**，覆盖

- 解析器：单包/逐字节/任意块大小/多 record 重组、尾随字节保留、无 SNI、
  SSLv2 与非 handshake 拒绝、超长 record、扩展越界等；
- 额度：预留/归还、超额拒绝计数、并发串行化、不会减成负数；
- 端到端：两个 SNI 真实 TLS 握手落到不同后端、逐字节与跨 record 分片、
  无路由关闭、ClientHello 超时关闭并释放额度、超额度拒绝、客户端中途断开、
  转发连接不占预读额度；
- 优雅停机（`tests/test_shutdown.py`，6 个）：空闲即退、预读连接在停机时被
  取消并归还额度、半关闭后反向数据继续传完、超过等待上限强制关闭、停机后
  拒绝新接入且 `/stats` 实时反映剩余转发数、毕业瞬间即释放预读额度。

进程级实测（经真实 uvicorn + 路由器链路，对路由器进程直接发真实 SIGTERM）：

- 两个 SNI 均协商 **TLSv1.3 / TLS_AES_256_GCM_SHA384**，证书链校验
  `Verify return code: 0 (ok)`，分别返回资产台/巡检台身份；
- 慢连接：预读占用随发送字节精确增长（如 12→52B），关闭后 `used_bytes` 归零；
- 超额度：16384B 额度下 2 个 6149B 连接持有（峰值 12298B），其余 8 个被立即
  关闭，`rejected_total` 累计、全部释放后 `used_bytes` 归零；
- 超时：仅发 record 头的连接在 3s 后被 EOF 关闭，`closed_timeout` +1 且额度归还；
- 明文/非法首字节：`closed_invalid` +1 且连接被关闭；无路由 SNI：`closed_no_route` +1。

停机专项进程级实测（真实子进程 + 真实信号）：

- **空闲退出**：无连接时发 SIGTERM，进程 **0.03s** 内以退出码 0 结束，日志走完
  `shutdown complete, exiting`；
- **半关闭回包**：客户端半关闭发送侧、后端在收到停机信号后继续流式回 512 KiB，
  字节一个不少地全部到达（`received 524288/524288`），连接清完后进程退出，
  未触发强制关闭计数；停机过程中经演示台 `/router/stats` 仍能读到
  `shutdown.in_progress=true`、`remaining_forwarding=1`；
- **超时停机**：同时持有 1 条预读连接（占 5B 额度）与 1 条永不结束的转发连接，
  SIGTERM 后预读连接立即 EOF、额度立刻归零，转发连接在 `shutdown_grace_seconds=1`
  到期后被强制关闭（`force-closing 1 connection(s)`），客户端收到 EOF，进程
  **1.04s** 退出（退出码 0），远早于 compose 配置的 15s 强杀时限；
- SIGINT 与 SIGTERM 走同一条停机路径，行为一致。

## 已知限制 / 未完成项

- 当前环境的 Python `ssl` 模块是裁剪构建，服务端侧没有 SNI 访问器
  （标准 CPython 的 `SSLObject.server_name` / `SSLSocket.servername` 均缺失，
  已实测确认）。因此后端 JSON 里的 `server_hostname` 在本环境为 `null`；
  代码已做 `server_name → servername → server_hostname` 回退，标准 CPython
  或官方 `python:3.11-slim` 镜像内会正常显示 SNI。SNI 分流本身不依赖该访问器，
  由路由器自行解析，功能不受影响。
- 证书为演示用自签 CA 签发，仅限开发/演示，生产应替换为正式证书并收敛
  admin 端口的暴露范围。
- 路由表为启动时加载的静态配置，暂不支持热更新与通配符/SNI 正则匹配。
- 本机环境没有 Docker 守护进程，`docker-compose.yml` 已按 compose 规范编写并
  通过 YAML 校验，但容器内联调需在有 Docker 的环境执行；本机已用与容器内
  相同的启动命令完成等价的进程级自测。
