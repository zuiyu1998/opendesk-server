# 开发指南

## 环境要求

- Rust 工具链（支持 edition 2024，建议使用最新 stable）
- `cargo`（随工具链安装）

查看版本：

```powershell
rustc --version
cargo --version
```

## 常用命令

```powershell
cargo run       # 构建并运行
cargo build     # 仅构建（debug）
cargo build --release
cargo test      # 运行测试
cargo fmt       # 格式化
cargo clippy    # 静态检查
```

## 目录约定

- 源代码放在 `src/`，二进制入口为 `src/main.rs`。
- 编译产物在 `target/`，已被 `.gitignore` 忽略，不要提交。
- 文档放在 `docs/`，改动代码时同步更新对应文档。

## 提交约定

建议使用简洁的祈使句描述，一次提交只做一件事，例如：

```
新增配置加载模块
修复路由参数解析错误
```

## 后续补充

- CI 流程（构建、测试、lint）
- 代码风格与依赖引入的评审要求
- 本地调试与日志查看方式
