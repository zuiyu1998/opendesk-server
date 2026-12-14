# opendesk-server

opendesk 的服务器端实现：**ID 服务**（地址解析/租约/中继票据/打洞信令）与
**中继服务**（QUIC + TCP/TLS 回退的字节流转发），协议规范见
[docs/opendesk-server-docs/api.md](docs/opendesk-server-docs/api.md)。

## 快速开始

```powershell
cargo test                        # 单元 + 集成测试
cargo run -- relay --port 47822 --tcp-port 47823
cargo run -- id-server --port 47821 --relay <relay-host>:47822
```

## Docker 一键部署

```powershell
docker compose up -d --build
# 或：./scripts/docker-up.sh
```

同一镜像拉起 ID 服务与中继，共享数据卷里的 `relay.secret` 与自签证书；
端口、通告地址与限速通过 `.env` 配置（见 [.env.example](.env.example)），
公网部署记得把 `RELAY_ADVERTISE` 改成域名或公网 IP。详见 [docs/docker.md](docs/docker.md)。

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| 47821/udp | QUIC `opendesk-id/1` | ID 服务 |
| 47822/udp | QUIC `opendesk-relay/1` | 中继（QUIC） |
| 47823/tcp（可配 443） | TLS `opendesk-relay/1` | 中继（TCP/TLS 回退） |

`relay.secret`（64 位十六进制）与自签证书默认在 `--home`/`$OPENDESK_HOME`/`./data` 下，
ID 服务与中继必须共用同一个 `relay.secret`。

## 结构

- `src/protocol.rs`：帧编解码与消息表（`api.md` 第 2、4、5 节）
- `src/ticket.rs`：HMAC-SHA256 票据（签名/校验，含规范测试向量）
- `src/ids.rs`：ID 服务状态机、QUIC 服务端、客户端辅助
- `src/relay.rs`：中继会话表、QUIC/TCP 入口、配对转发与指标
- `src/tls.rs` / `src/config.rs` / `src/addr.rs`：证书、配置与地址工具
- `Dockerfile` / `docker-compose.yml` / `docker/entrypoint.sh`：容器化部署

更细的设计与开发说明见 [docs/README.md](docs/README.md)，容器部署见 [docs/docker.md](docs/docker.md)。
