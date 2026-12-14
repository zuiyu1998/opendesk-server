# opendesk-server 文档

本目录存放 `opendesk-server` 的设计与开发文档。

| 文档 | 内容 |
| --- | --- |
| [architecture.md](architecture.md) | 代码结构、运行时模型、关键不变量与未实现项 |
| [development.md](development.md) | 构建、测试、CLI 运行、目录与提交约定 |
| [docker.md](docker.md) | Docker 镜像与 compose 一键部署、端口/密钥/运维 |
| [opendesk-server-docs/](opendesk-server-docs/README.md) | 外部规范子模块：线协议、ID 服务、中继、隧道、部署 |

## 快速开始

```powershell
cargo test                       # 65 个测试（39 单元 + 26 集成）
cargo run -- relay --port 47822 --tcp-port 47823
cargo run -- id-server --port 47821 --relay <relay>:47822

docker compose up -d --build     # 一键部署（详见 docker.md）
```

协议细节以子模块 `opendesk-server-docs/api.md` 为准；本仓库实现与之对应的线格式测试向量
（`tests/wire_vectors.rs`）。

## 子模块

`opendesk-server-docs/` 是独立仓库 [zuiyu1998/opendesk-server-docs](https://github.com/zuiyu1998/opendesk-server-docs) 的子模块，来源项目以该仓库为准：

```powershell
git submodule update --init --recursive   # 首次拉取
git -C docs/opendesk-server-docs pull      # 更新内容
```

## 约定

- 文档使用 Markdown，文件名小写、以 `-` 分词。
- 新增模块时同步更新 `architecture.md`。
- 涉及接口或配置变更时，在本目录新增对应说明并在上表登记。
