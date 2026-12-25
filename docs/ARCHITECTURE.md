# MavltGuard 架构设计与安全不变量 (`ARCHITECTURE.md`)

## 1. 五层单向依赖架构

依赖严格遵循单向流 `L4 -> L3 -> L2 -> L1 -> L0`，禁止逆向引用与同层循环依赖：

```mermaid
flowchart TD
    L4["L4 交付交互层：React Studio UI (src/) + Tauri Commands & Tray (src-tauri/src/commands.rs, tray.rs)"]
    L3["L3 业务编排层：GuardServices / SentinelWatcher / CheckupEngine / SafeActionExecutor (src-tauri/src/services/)"]
    L2["L2 基础能力层：SQLite WAL GuardDb / QuarantineVault / OfflineGeoIP (storage/, quarantine/, geoip/)"]
    L1["L1 平台适配层：PlatformProbe Trait -> macOS (libproc/nettop/plist/pmset) | Windows (Win32/IPHelper/Reg)"]
    L0["L0 零依赖核心层：Domain Models / App Grouping / Human Process Dictionary / Safety & Risk Rules (domain/)"]

    L4 --> L3 --> L2 --> L1 --> L0
```

## 2. 模块职责边界

| 层级 | 目录/文件 | 职责与边界约束 |
| :--- | :--- | :--- |
| **L0** | `src-tauri/src/domain/` | 纯 Rust 数据结构、进程按应用归组算法、常见进程人话词典、系统关键进程/路径/标签硬编码保护表、端口与外连风险评级。**零 OS API / 零 IO / 零 UI 依赖**。 |
| **L1** | `src-tauri/src/platform/` | 跨平台 `PlatformProbe` Trait，按 `cfg(target_os)` 分发至 `macos.rs`（`libproc` + `nettop` + `pmset` + `plist` + `lsof` + `scutil` + `ifconfig` + `diskutil` + `osascript` + `networksetup` + `socketfilterfw` + `pbpaste`/`pbcopy`）与 `windows.rs`（Win32/IPHelper/Registry/TaskScheduler）。内置有界 `icon_cache`（128 项）、`sig_cache`（512 项）与 15s `muted_cache`，支持 `get_network_environment`（DNS/接口/Hosts）、`open_app_bundle`（严格 `.app` canonicalize 白名单）、废纸篓只读摘要、`Power Nap` / 系统休眠解析及 `toggle_finder_pathbar` / `toggle_dock_autohide` / `toggle_mute` / `strip_clipboard_formatting`。全部系统工具调用采用固定白名单参数、URI 枚举与规范化路径校验。 |
| **L2** | `src-tauri/src/storage/` | 捆绑版 `rusqlite`（WAL 模式 + `foreign_keys=ON` + `busy_timeout=5000`），只增不改表结构：`startup_snapshots`、`sentinel_events`、`action_rollback_journal`、`network_daily_stats`、`app_prefs`（JSON 偏好已新增 `showFloatingBall` 默认开启）。 |
| **L2** | `src-tauri/src/quarantine/` | 安全隔离区 `~/.mavltguard/quarantine/<rollback_id>/`，跨设备原子移动 + SHA-256 校验 + 一键原路还原，严禁静默 `rm -rf`。 |
| **L2** | `src-tauri/src/geoip/` | 离线 IP 分类引擎（回环、局域网、`198.18.0.0/15` Fake-IP 代理网段、常见主流云厂商/DNS CIDR 画像）。 |
| **L3** | `src-tauri/src/services/` | 采样与速率差分计算、短 TTL 合并缓存（`processes_cache` 2s / `ports_cache` 3s / `sleep_cache` 4s / `startup_cache` 30s）、超轻量悬浮球遥测 `get_float_vitals`、60s 低开销自启变动哨兵、一键安全体检评分、受 L0 安全护栏约束的操作执行器（含批量应用退出 `stop_app_group`、系统低电量模式、防火墙规则查询与解除、网络环境读取 `get_network_environment`、应用安全启动 `open_app_bundle` 及全部工具箱动作）。 |
| **L4** | `src-tauri/src/commands.rs` & `tray.rs` | 极薄 IPC 路由、系统托盘控制与**双窗口生命周期管理**（主控制台 `main` + 透明置顶无边框小浮球 `float-ball`）；新增 `get_float_vitals`、`toggle_floating_ball`、`set_float_ball_expanded`（屏幕边界锚定防裁剪）、`show_main_window`、`get_network_environment`、`open_app_bundle`，支持托盘一键显隐悬浮球与跨窗口 `mavltguard:navigate` / `mavltguard:prefs-updated` 事件同步。 |
| **L4** | `src/` | React 19 + TS + Tailwind + Studio Design System v1（`tokens.css` 四层景深 + `ui/` 原子原语 + `components/Sidebar.tsx` 窄版折叠导航 + `components/CommandPalette.tsx` 含快捷操作指令 + `components/FloatingBallApp.tsx` 独立轻量小浮球入口 + `⌘1-8` 切页 + 业务视图）。`src/main.tsx` 按 `?window=float-ball` 路由至独立低内存悬浮球组件，与主窗隔离渲染。前端图标采用有界 LRU（160 项）与按 key 精准订阅，非活跃存储重扫描结果 2 分钟自动释放，主窗隐藏时自动暂停前端高频轮询。 |

## 3. 安全不变量

1. **零 `.unwrap()` / `.expect()` 生产代码**：通过 Cargo/Crate Clippy Lint 强制拦截，所有锁与 IO 均返回结构化 `GuardError`。
2. **系统关键资产硬保护**：`domain::safety` 在执行任何终止、禁用、隔离操作前强制拦截核心进程、`/System/**` 与受保护目录。
3. **操作全留痕且可撤销**：每次禁用自启或隔离残留文件均先落隔离区与 `action_rollback_journal`，支持一键原路还原。
4. **零后台遥测**：应用自身不发起任何外网 HTTP/DNS 遥测请求，所有检测与归属识别均在本地完成。
5. **动态降频低耗**：后台仅每 60s 做一次轻量自启快照比对；前端轮询监听 `document.visibilityState`，隐藏时自动停轮询。
