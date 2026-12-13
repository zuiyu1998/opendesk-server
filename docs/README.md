# opendesk-server 文档

本目录存放 `opendesk-server` 的设计与开发文档。

| 文档 | 内容 |
| --- | --- |
| [architecture.md](architecture.md) | 项目结构、模块划分与后续演进方向 |
| [development.md](development.md) | 本地环境、构建、运行与代码规范 |
| [opendesk-server-docs/](opendesk-server-docs/README.md) | 外部文档子模块，含接口、隧道、中继、部署等说明 |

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
