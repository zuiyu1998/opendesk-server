# 架构说明

> 协议规范以子模块 [opendesk-server-docs/](opendesk-server-docs/api.md) 为准，本文只描述本仓库的实现结构。

## 代码结构

```
opendesk-server
├── Cargo.toml
├── docs/                        # 本仓库文档 + 规范子模块
├── src/
│   ├── main.rs                  # CLI：id-server / relay / gen-secret
│   ├── lib.rs                   # 模块导出
│   ├── protocol.rs              # 帧编解码、消息类型、常量与上限
│   ├── ticket.rs                # 票据编码 + HMAC-SHA256 + 常量时间校验
│   ├── addr.rs                  # 地址格式化/解析（IPv6 方括号）
│   ├── tls.rs                   # 自签证书、QUIC/TCP TLS 配置
│   ├── config.rs                # TOML 配置补齐、relay.secret 管理
│   ├── ids.rs                   # ID 服务状态机 + QUIC 服务端 + 客户端辅助
│   └── relay.rs                 # 中继服务 + QUIC/TCP 双入口 + 客户端辅助
└── tests/
    ├── wire_vectors.rs          # api.md 第 9 节线格式向量与畸形输入
    ├── punch_session.rs         # ID 服务端到端（注册/租约/票据/Control/打洞）
    ├── relay_session.rs         # QUIC 中继配对与转发
    └── relay_tcp_session.rs     # TCP/TLS 回退与跨传输配对
```

## 运行时模型

- 每个服务由 `ids::start` / `relay::start` 在**独立线程 + current-thread 运行时**中启动，
  返回句柄（`local_addr()`、`stop()`、`join()`）；CLI 主线程等待 Ctrl+C 后停止并 join。
- 服务内部：quinn 端点 `accept` 循环 + 每连接/每流任务，任务放进 `JoinSet`；
  停止时先 `endpoint.close()`，再 `abort_all()`，避免等待挂起连接。
- ID 服务的 `Control` 连接使用**专用读任务 + mpsc** 读取续约/请求，
  避免 `select!` 取消到半帧读取而破坏流状态。
- 中继的 QUIC 与 TCP 入口共用一张 `RelayState` 会话表，
  统一抽象为 `Duplex = Box<dyn AsyncReadWrite>`，因此支持跨传输配对（QUIC 主机 + TCP 客户端）。

## 关键不变量

| 位置 | 不变量 |
| --- | --- |
| `protocol.rs` | 帧长 `1 + payload`；`length == 0` 或 `> 4 MiB` 即协议错误，不做重同步 |
| `ticket.rs` | `hex(payload).hex(HMAC-SHA256(secret, payload))`；校验使用常量时间比较并检查角色、session、有效期 |
| `ids.rs` | 租约 45 s，续约保留 `relay_session`/`public_addr`；过期条目不得带入新注册；`Control` 用 epoch 代际替换，旧连接退出不删除新通道 |
| `ids.rs` | `public_addr` 取连接对端地址；`candidates` = 公网观察地址 + 上报 `ip:port` 去重；打洞每 ID 60 s 最多 6 次 |
| `relay.rs` | 容量检查 + `session_id` 生成在同一临界区（`reserved` 预留集合）；`ConnectClient` 原子取走会话；隧道票据 `ticket.id` 必须等于请求 `id` |
| `relay.rs` | 配对后只做双向字节拷贝，单方向 EOF 后半关闭，另一方向继续；带宽按每方向限速 |

## 数据流

```text
主机 --Register/Lookup/Control--> ID 服务 --PunchNotify--> 主机
客户端 --LookupPunch/Punch--> ID 服务
主机 --HostTicket--> ID 服务 --票据--> 主机 --AllocateHost--> 中继 --Allocated{session_id}--> 主机
主机 --SetRelaySession--> ID 服务
客户端 --LookupRelay/LookupPunch--> ID 服务 --client 票据--> 客户端 --ConnectClient--> 中继
中继 --Paired--> 主机/客户端 --字节转发（嵌套 TLS 由两端完成）--> 双方
```

## 有意未实现

- 多中继/就近选择：当前单中继地址。
- 指标导出：只有 `RelayHandle::metrics()`（active/total/bytes），未接 Prometheus。
- 嵌套 TLS、`Hello/Welcome`、打洞探测 `opendesk-punch/1`：属于主机/客户端行为，中继只转发字节。
- 持久化：ID 表、控制通道、中继会话表均在内存，重启后清空（`relay.secret` 与证书落盘）。
