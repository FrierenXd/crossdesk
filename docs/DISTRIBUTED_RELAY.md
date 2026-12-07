# 分布式中继节点部署指南（主控 + 多国内/海外中继）

本架构采用 **单主控 + 多无状态 Coturn 中继节点** 模式：

- **主控节点**（`apps/account-server` + `crossdesk-server`）：负责账号鉴权、设备在线状态、节点健康探测与每次远控连接的最优链路调度。
- **中继节点**（国内/海外任意数量 VPS）：仅需运行一个轻量级 **Coturn** 容器，无需数据库、无需同步用户数据。

## 选路原理

1. **客户端自动测速**：桌面端启动、每 3 分钟及系统唤醒时，通过 `GET /api/v1/relay-nodes` 拉取健康节点列表，并发发送轻量 RFC 5389 UDP STUN Binding 包测量每个节点的 **中位 RTT 与丢包率**，并上报 `POST /api/v1/relay-probes`（同时兼容账号登录与仅客户端密钥模式）。
2. **每次连接实时选优**：当控制端发起连接（`user_join_transmission` → `offer`）时，主控 `/signal` 网关为双端统一计算综合代价：
   - 双端均有实测数据：`Score(R) = RTT(控制端↔R) + RTT(被控端↔R) + 丢包惩罚 + 负载惩罚 + 优先级微调`
   - 仅单端有实测：按已测端延迟排序并优先可达节点
   - 尚无实测（如老版本/移动端）：按不同地区标签自动分散挑出 Top-K（默认最多 3 个）节点，交由 MiniRTC/libnice 并发 ICE 竞速选出最快连通路径
3. **一跳中继一致性**：同一会话的控制端与被控端在主控侧复用同一份缓存的有序节点列表，分别动态签发带过期时间（默认 1 小时）的 Coturn HMAC-SHA1 临时凭据，保证两端走同一个最优中继一跳直达，并在主节点异常时无缝切换备选节点。
4. **平滑回退**：如果管理后台尚未启用任何中继节点，网关不改写信令消息，自动保持主控本地默认 Coturn 行为不变。

## 1. 在新中继服务器部署 Coturn

提供三种方式，任选其一即可（只需在云安全组放通 `3478` TCP/UDP 和 `50000-60000` UDP）：

### 方式 A：管理后台 SSH 一键自动部署（推荐）

1. 打开主控后台 `/admin` → **分布式中继节点** → **SSH 自动部署**。
2. 填写节点名称、地区标签、SSH 地址/端口/用户名，以及 SSH 密码或私钥（凭据仅本次内存使用，绝不入库）。
3. 点击 **一键 SSH 自动部署并纳管**，主控会自动登录节点机安装 Docker（含国内镜像兜底）、生成配置、放通本机防火墙、启动 Coturn、自动入库并触发 STUN 探活，页面下方实时展示终端日志。

### 方式 B：节点机一键安装命令

在后台切换 **手动添加 / 一键命令**（或在已有节点行点击 **一键命令**）直接复制，或在目标 Linux 服务器执行：

```bash
curl -fsSL 'https://uu.chengyifei.top/relay-node/install.sh' | sudo bash -s -- \
  --external-ip 'YOUR_PUBLIC_IP' \
  --port 3478 --min-port 50000 --max-port 60000 \
  --secret 'YOUR_64_HEX_SECRET'
```

也支持直接使用仓库脚本 `scripts/install-relay-node.sh`（参数相同；省略 `--external-ip` 时自动探测公网 IP，省略 `--secret` 时自动生成密钥并打印）。

### 方式 C：手动 Docker Compose

复制仓库中 `docker/relay-node/docker-compose.yml` 与 `docker/relay-node/.env.example`（重命名为 `.env`）到节点机，填好 `EXTERNAL_IP` 和 `COTURN_AUTH_SECRET` 后执行 `docker compose up -d`。

## 2. 验收与选路观测

1. 在主控管理后台 `/admin` → **分布式中继节点**，确认目标节点显示 **健康（UDP✓ TCP✓）**。
2. 发起远控连接后，可在页面下方 **最近自动选路记录** 查看每次会话命中的最优节点、选路依据与估算双端总 RTT。

## 3. 主控可选环境变量

可在主控 `apps/account-server/.env` 按需调整：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RELAY_CREDENTIAL_TTL_SEC` | `3600` | 单次会话下发的 Coturn 临时凭据有效期（秒，范围 60~86400） |
| `RELAY_PROBE_INTERVAL_SEC` | `30` | 主控后台 STUN 探活周期（秒，连续失败 2 次自动熔断摘除，恢复后自动重新上线） |
| `RELAY_MAX_ICE_NODES` | `3` | 单次会话最多下发的中继节点数（1~4，按最优顺序排列，兼顾备选容灾与 libnice 8 端点上限） |
| `MASTER_RELAY_HOST` | 空 | 主控本机内置 Coturn 公网 IP；与 `MASTER_RELAY_SECRET` 同时配置时启动自动纳管进 `relay_nodes` 并标记「主控内置」 |
| `MASTER_RELAY_PORT` | `3478` | 主控本机内置 Coturn 监听端口（同时用于拦截 SSH 自动部署误对主控同端口重复部署） |
| `MASTER_RELAY_SECRET` | 空 | 主控本机内置 Coturn 的 `static-auth-secret`（`scripts/deploy-account-server.sh` 会自动从 `crossdesk_coturn` 同步） |
| `MASTER_RELAY_NAME` | `主控内置中继` | 自动纳管时的默认显示名称（后台修改后重启会保留） |
| `MASTER_RELAY_REGION` | `global` | 自动纳管时的默认地区标签（后台修改后重启会保留） |
| `MASTER_RELAY_PRIORITY` | `100` | 自动纳管时的默认优先级 |

## 4. 可选：海外信令边缘反代

如果主控部署在国内、海外客户端连接 `/signal` 偶发抖动，可在海外任意中继节点加一层轻量 Nginx WSS 反代（仅转发 `/signal` 与 `/account/api/v1` 到主控），依然保持单主控无状态扩展，无需部署多套数据库或信令集群。
