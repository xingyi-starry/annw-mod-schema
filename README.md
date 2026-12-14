# ANNW Mod Schema

ANNW Mod 元数据与安装策略的共用 Rust 核心，供桌面管理器和元数据工具共同使用。Rust crate 保持 `annw-mod-core` 名称；JSON 协议版本仍为 1。

提供 Mod/runtime/索引模型、JSON Schema 导出、路径策略、依赖解析、归档与 SHA-256 校验、minisign 验签和下载来源规则。库只解压到临时目录，不修改游戏目录。

```text
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

[annw-mod-manager](https://github.com/xingyi-starry/annw-mod-manager) 负责 Windows 桌面界面、发现、账本和事务部署。[annw-mod-meta](https://github.com/xingyi-starry/annw-mod-meta) 收录 CLI、Mod 元数据、配套 Skills 与作者/维护者文档；`annw-mod-tool schema export` 使用本库生成编辑器 Schema。

依赖是明确的单向关系：安装 A 会补齐其声明的 B，安装 B 不会引入 A。支持将多个明确选择的版本统一解析；依赖不兼容和循环会阻止部署。旧清单中的 `optional: false` 可继续读取，新清单省略该字段，`optional: true` 不再有效。

消费方固定 Git 提交并提交 Cargo.lock，不跟随浮动分支。模型或安全规则变更须同步检查 CLI、元数据 Schema 与客户端兼容性。

Windows 本地构建使用 `cargo +stable-x86_64-pc-windows-msvc`，避免切换全局工具链；Linux 使用原生 Rust 工具链。

MIT 许可。代码迁自 `annw-mod-manager` 提交 `de83f3c3a6167031bba9c0e5b2c938bccc526b3b`。
