# 发布安全与校验说明 (`RELEASE_SECURITY.md`)

## 1. 发版前必过门禁
- 前端类型检查与 AST UI 规范门禁：`npm run typecheck && npm run test && npm run build`
- Rust 格式、严格 Clippy 与全量单测：`cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
- 零遥测与权限红线自查：确认无新增外部网络上报、无内核驱动、无硬编码路径或真实 IP。

## 2. 打包白名单与防泄露红线
- **允许打入**：编译产物（`.dmg` / `.app` / `.msi` / `.exe`）、`README.md`、`LICENSE-MIT`、`LICENSE-APACHE`、`SHA256SUMS.txt`。
- **严禁打入**：`~/.mavltguard/` 运行期 SQLite 库、隔离区文件、任何 `.env` 或真实机器日志/主机信息。

## 3. 下载校验
```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```
