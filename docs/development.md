# 开发指南

## 环境要求

- Rust 工具链（edition 2024，`rust-version = 1.85`；本仓库在 1.100 上验证）
- `cargo`（随工具链安装）

```powershell
rustc --version
cargo --version
```

## 构建与测试

```powershell
cargo build                 # debug
cargo build --release
cargo test                  # 全部测试（单元 + 集成）
cargo fmt                   # 格式化
cargo clippy --all-targets  # 静态检查
```

当前测试构成：

| 目标 | 内容 |
| --- | --- |
| `cargo test --lib` | 39 个单元测试：线格式、票据向量、配置、证书、ID 状态机、中继会话表 |
| `cargo test --test punch_session` | 9 个：注册/查询/租约/票据/Control/打洞/限速/IPv6 |
| `cargo test --test relay_session` | 7 个：QUIC 分配与配对、票据/容量/过期/重复配对 |
| `cargo test --test relay_tcp_session` | 4 个：TCP 回退、跨传输配对、关闭监听 |
| `cargo test --test wire_vectors` | 6 个：`api.md` 第 9 节逐字节向量 + 畸形输入 |

> 依赖已缓存在本机 `~/.cargo/registry`。若构建环境无法访问 `static.crates.io`，
> 使用 `cargo build --offline` / `cargo test --offline`。

## 运行

```powershell
# 中继：QUIC 47822 + TCP/TLS 回退 443
cargo run -- relay --bind 0.0.0.0 --port 47822 --tcp-port 443 --max-bandwidth-mbps 20

# ID 服务：地址解析 + 中继票据
cargo run -- id-server --bind 0.0.0.0 --port 47821 --relay <relay>:47822

# 生成 relay.secret
cargo run -- gen-secret
```

## Docker

```powershell
docker compose up -d --build    # ID 服务 + 中继，共享数据卷
docker compose logs -f relay
docker compose down
```

镜像为多阶段构建（`rust:slim-bookworm` → `debian:bookworm-slim`），
端口、`RELAY_ADVERTISE`、限速等通过 `.env` 配置；完整说明见 [docker.md](docker.md)。

`relay.secret` 与自签证书（`cert.der`/`key.der`）位于数据目录：
`--home <DIR>`，否则 `$OPENDESK_HOME`，最后回退到 `./data`。ID 服务与中继必须共享同一个 `relay.secret`。

配置默认读取 `<home>/config.toml`，缺失文件或缺段时自动补齐默认值
（`[id]`/`[relay]`/`[connection]`，见规范 `deployment.md`）。

## 目录约定

- 源代码放在 `src/`，二进制入口为 `src/main.rs`，可复用逻辑放 `src/lib.rs` 导出的模块。
- 编译产物在 `target/`、运行数据在 `data/`，均被 `.gitignore` 忽略。
- 协议或行为变更时同步更新 `docs/architecture.md` 与子模块外的测试。

## 提交约定

简洁的祈使句，一次提交只做一件事，例如：

```
实现中继 TCP/TLS 回退
修复 IPv6 客户端端点地址族不匹配
```
