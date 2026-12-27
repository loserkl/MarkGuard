# Changelog

## [0.1.0] - 2026-12-27

### ✨ 更新亮点

- **应用与端口人话雷达**：自动归组后台 Helper 进程，显示真实物理内存与中文解释，标注阻止休眠进程，并高亮 `0.0.0.0` 对外暴露端口。
- **电池与合盖息屏后台模式**：实时查看电池健康、功率与防休眠状态；开启后合盖自动息屏并保持后台持续运行任务（适合 AI 训练与长任务，外接显示器自动避让）。
- **零驱动联网监控与本机防火墙**：无需内核驱动即可按应用观测外连目标、上下行速率与累计流量，内置离线归属地与代理识别，支持一键按应用阻断。
- **开机自启哨兵与可撤销隔离箱**：清晰列出用户级/第三方系统级自启项与失效残留；所有禁用与清理操作均先移入本地隔离箱并记入回滚账本，随时一键还原。
- **本机工具箱与 Ed25519 签名热更新**：内置高频系统维护工具、全键盘 `⌘K / Ctrl+K` 指令面板、深浅自动主题与黑白柴犬家族图标；支持约 450 KB 的签名轻量热更新与一键回滚。

### 📦 全平台下载与升级说明

| 平台 | 推荐下载 | 说明 |
| --- | --- | --- |
| **macOS Apple Silicon** | `MavltGuard-0.1.0-macos-aarch64.dmg` | M1–M4 Mac（直装单文件） |
| **macOS Intel** | `MavltGuard-0.1.0-macos-x64.dmg` | Intel 芯片 Mac（由 GitHub Actions 自动构建） |
| **Windows 64 位 (x64)** | `MavltGuard-0.1.0-windows-x64-setup.exe` · `MavltGuard-0.1.0-windows-x64.msi` · `MavltGuard-0.1.0-windows-x64-portable.zip` | 主流 Windows 10/11（由 GitHub Actions 自动构建） |
| **在线热更新（已安装用户）** | `mavltguard-hot-0.1.0.tar.gz` · `mavltguard-update.json` | 应用内「设置 → 存储与关于 → 检查更新」一键升级 |

### 🔐 首次打开提示与校验说明

- **macOS**：拖入「应用程序」后如提示无法验证开发者或已损坏，终端执行一次 `xattr -cr /Applications/MavltGuard.app`。
- **Windows**：如遇 SmartScreen 提示，点击「更多信息」→「仍要运行」。
- **完整性校验**：下载后可与附件中的 `SHA256SUMS.txt` 核对：`shasum -a 256 -c SHA256SUMS.txt --ignore-missing`。
