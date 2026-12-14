# Docker 部署

`opendesk-server` 的 Docker 支持把 **ID 服务**与**中继服务**打成同一个镜像，
用 `docker-compose.yml` 一次拉起两个容器，共享数据卷（`relay.secret` 与自签证书）。

## 1. 一键启动

```powershell
docker compose up -d --build
```

或使用脚本（自动创建 `.env` 并给出端口提示）：

```bash
./scripts/docker-up.sh
```

启动后：

| 服务 | 容器 | 容器内端口 | 宿主端口（默认） |
| --- | --- | --- | --- |
| 中继（QUIC） | `opendesk-relay` | 47822/udp | 47822/udp |
| 中继（TCP/TLS 回退） | `opendesk-relay` | 47823/tcp | 47823/tcp |
| ID 服务 | `opendesk-id` | 47821/udp | 47821/udp |

两个容器都会等待/生成同一个 `/data/relay.secret`（入口脚本用 `flock` 互斥），
因此首次启动不需要手工准备密钥。

## 2. 配置

复制 `.env.example` 为 `.env`（脚本会自动复制），compose 会读取同目录 `.env`：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `RELAY_ADVERTISE` | `127.0.0.1` | 客户端可访问的中继主机名/IP；**公网部署必须修改**，否则 ID 服务会通告错误地址 |
| `ID_PORT` | `47821` | ID 服务宿主端口（UDP） |
| `RELAY_QUIC_PORT` | `47822` | 中继 QUIC 宿主端口（UDP） |
| `RELAY_TCP_PORT` | `47823` | 中继 TCP/TLS 宿主端口；公网可设为 `443` |
| `RELAY_MAX_SESSIONS` | `1024` | 最大并发中继会话 |
| `RELAY_MAX_BANDWIDTH_MBPS` | `0` | 每会话带宽上限，0 = 不限 |
| `RUST_LOG` | `info` | 日志级别 |

ID 服务通告的中继地址由 `RELAY_ADVERTISE` 与两个宿主端口拼成，
所以**修改宿主端口后必须同步**，否则客户端会连到未映射的端口。

## 3. 数据与持久化

命名卷 `opendesk-data` 挂载到容器 `/data`，存放：

- `relay.secret`：64 位十六进制，ID 服务与中继共享；
- `cert.der` / `key.der`：自签 TLS 证书（QUIC 与 TCP/TLS 共用）。

```powershell
docker compose exec relay cat /data/relay.secret   # 查看共享密钥
docker volume inspect opendesk-data                 # 卷位置（可备份）
docker compose down -v                              # 停止并删除卷（密钥/证书重置）
```

容器以非 root 用户运行。若要改用宿主目录绑定挂载，需要把目录所有者改成容器内用户：

```yaml
volumes:
  - ./data:/data
```

```powershell
docker compose run --rm relay id        # 查看容器内 UID/GID
```

## 4. 公网部署

1. 在 `.env` 中设置 `RELAY_ADVERTISE=<域名或公网 IP>`；
2. 防火墙放行 `47821/udp`、`RELAY_QUIC_PORT/udp`、`RELAY_TCP_PORT/tcp`；
3. 需要 TCP 443 时设置 `RELAY_TCP_PORT=443`（容器内仍监听 47823，由宿主端口映射转发，无需容器特权）；
4. 只放行 TCP 时，直连/打洞与 QUIC 中继不可用，但 TCP/TLS 中继仍可工作。

## 5. 运维

```powershell
docker compose ps                     # 状态
docker compose logs -f relay          # 中继日志（“中继会话已配对”等）
docker compose logs -f id-server      # ID 服务日志
docker compose restart id-server      # 仅重启 ID 服务
docker compose up -d --build          # 升级（git pull 后重建）
docker compose down                   # 停止（保留卷）
```

自检要点：

- 两个容器均为 `running`，日志出现 `ID 服务已启动` / `中继服务已启动`；
- `docker compose exec relay cat /data/relay.secret` 与 `docker compose exec id-server cat /data/relay.secret` 输出一致；
- 中继日志在客户端连接后出现 `中继会话已分配` 与 `中继会话已配对`。

## 6. 镜像构建说明

- 构建阶段 `rust:slim-bookworm`，运行阶段 `debian:bookworm-slim`（同一 bookworm glibc）；
- `.dockerignore` 只保留 `Cargo.toml`、`Cargo.lock` 与 `src/`，上下文很小；
- 首次构建需要能拉取基础镜像与 crates.io 依赖；离线/内网环境可改用镜像仓库代理，
  或先 `cargo vendor` 后调整 `Dockerfile` 的依赖来源；
- 需要固定工具链时可把 `FROM rust:slim-bookworm` 改为具体版本 tag（如 `rust:1.85-slim-bookworm`）。

## 7. 限制

- 单实例部署：ID 表、Control 通道、中继会话表都在内存，容器重启后清空（密钥与证书持久化）；
- 未内置 HTTP 健康检查/指标端点，`RelayHandle::metrics()` 只在进程内可用，运维以日志为准；
- 多中继/就近选择未实现，compose 中只有单个中继服务。
