# MarkGuard 架构设计与安全不变量 (`ARCHITECTURE.md`)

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
| **L0** | `src-tauri/src/domain/` | 纯 Rust 数据结构（含 `InstallerPackageItem`、`clamshell_keep_awake`、网络 X 光 `NetXraySnapshot`/`ProxyTopology`/`PortOwnerInsight`/`NetDiagnoseReport`）、进程按应用归组算法、常见进程人话词典、常见开发/系统端口语义识别（`describe_well_known_port`）、双端安装包文件名识别与已安装应用模糊匹配（`is_installer_filename` / `match_installer_to_installed_app`）、系统关键进程/路径/标签硬编码保护表、端口与外连风险评级、网络分流 X 光纯规则引擎（`parse_diagnose_target` / `match_proxy_bypass` / `classify_tunnel_interface` / `extract_java_proxy_flags` / `detect_port_conflicts` / `judge_route_verdicts` R1–R11 / `build_client_proxy_matrix` / `validate_loopback_controller_url`）。**零 OS API / 零 IO / 零 UI 依赖**。 |
| **L1** | `src-tauri/src/platform/` | 跨平台 `PlatformProbe` Trait，按 `cfg(target_os)` 分发至 `macos/{mod,storage,network,system}.rs`（4 模块，含 `pmset -a disablesleep` 合盖息屏后台运行、IOKit/CoreGraphics 合盖物理状态探测、安装包专清，以及网络 X 光只读探针 `probe_system_proxy_config`/`list_routes`/`lookup_route`/`list_tcp_state_counts`/`list_docker_port_mappings`/`list_zombie_pids`）与双端对等能力的 `windows.rs`（`Win32_Battery`、`powercfg` 合盖开关、`SC_MONITORPOWER` 息屏、注册表代理 + `netsh winhttp` + `route print -4` + `Find-NetRoute` + `netstat -ano` 状态统计 + 2s 超时 Docker 端口映射）。内置有界 `icon_cache`（128 项）、`sig_cache`（512 项）与 15s `muted_cache`，全部系统工具调用采用固定白名单参数与规范化路径/IP 校验。 |
| **L2** | `src-tauri/src/storage/` | 捆绑版 `rusqlite`（WAL 模式 + `foreign_keys=ON` + `busy_timeout=5000`），只增不改表结构：`startup_snapshots`、`sentinel_events`（复用记录网络拓扑变更时间线 `net_*`）、`action_rollback_journal`、`network_daily_stats`（新增 `query_weekly_network_stats` 7 日聚合）、`app_prefs`（含可选的本机回环 Clash/mihomo 控制接口配置）、`battery_health_daily`（每日电池健康历史曲线）。 |
| **L2** | `src-tauri/src/quarantine/` | 安全隔离区 `~/.markguard/quarantine/<rollback_id>/`，跨设备原子移动 + SHA-256 校验 + 一键原路还原，严禁静默 `rm -rf`。 |
| **L2** | `src-tauri/src/geoip/` | 离线 IP 分类引擎（回环、局域网、`198.18.0.0/15` Fake-IP 代理网段、常见主流云厂商/DNS CIDR 画像）。 |
| **L3** | `src-tauri/src/services/` | 采样与速率差分计算、短 TTL 合并缓存（`processes_cache` 2s / `ports_cache` 3s / `sleep_cache` 4s / `startup_cache` 30s / `net_xray_cache` 10s / `docker_ports_cache` 30s / `tray_net_cache` 15s）、60s 低开销哨兵（新增/篡改启动项 + 磁盘/内存/低电量 + 合盖低电量 + 异常上传 + 隔离箱久存 + 电池健康日快照 + **网络拓扑变化时间线**：代理开关/端口失联、TUN 起停、VPN/默认路由切换、代理内核退出）、网络 X 光诊断编排（`checkup.rs`：网络全景、端口孤儿/僵尸/冲突/Docker/JVM 透视、逐步链路诊断 + 3s 主动 TCP 探活、严格本机回环只读 Clash/mihomo `/configs` + `/connections` 读取）、合盖息屏守护状态机、双端防休眠、一键安全体检评分及受 L0 护栏约束的操作执行器。 |
| **L4** | `src-tauri/src/commands.rs` & `tray.rs` | 极薄 IPC 路由（含 `stop_app_group`、`open_local_port`、`set_low_power_mode`、`set_clamshell_keep_awake`、`scan_installer_packages`、`list_firewall_apps`、`unblock_app_firewall`、`get_network_environment`、`open_app_bundle`、`get_weekly_network_stats`、`inspect_process_details`、热更新指令 `get_hot_update_status` / `check_hot_update` / `apply_hot_update` / `rollback_hot_update` / `open_release_page`，以及网络 X 光指令 `get_net_xray` / `diagnose_net_target` / `inspect_port_owner`）、可自定义菜单栏显示模板（`compact/cpu_mem/network/net_mode/power/icon_only`）、托盘网络 X 光快查与快捷诊断事件，以及 macOS 原生 Carbon 全局唤起快捷键（`opt_shift_g/cmd_shift_m/opt_space/off`）。 |
| **L4** | `src-tauri/src/updater.rs` | 手动触发的 Ed25519 签名验证前端热更新引擎 + `markguard://` 自定义本地协议服务（macOS `markguard://localhost` / Windows `http://markguard.localhost`）。优先加载 `~/.markguard/web-bundles/<ver>/` 中验签通过的前端包，缺失或主程序升级后自动回退至内置 `dist/`；支持 GitHub Releases（`loserkl/MarkGuard`）主源 + Gitee Releases 备用源，仅允许 HTTPS 白名单域名、限制压缩与解压体积、拦截路径穿越与符号链接。 |
| **L4** | `src/` | React 19 + TS + Tailwind + Studio Design System v1（`tokens.css` 四层景深 + `ui/` 原子原语含 `InspectorPager` + `lib/platform.ts` 双端快捷键/文件管理器文案、Schema 版本化持久化、纯净复制与 `*Map` 索引构建器 + `hooks/useKeyboardNav.ts` 列表 `↑/↓` 导航 + `React.lazy` 按需懒加载与空闲预加载 + `App.tsx` 单调请求序号防竞态与切换动作策略表 + 电池页合盖息屏后台模式 + 空间清理「安装包专清」 + 应用页「场景启停」省电/AI 清场与开工启动组）。前端图标采用有界 LRU（160 项）与按 key 精准订阅，非活跃存储重扫描结果 2 分钟自动释放，主窗隐藏时自动暂停前端高频轮询。 |

## 3. 安全不变量

1. **零 `.unwrap()` / `.expect()` 生产代码**：通过 Cargo/Crate Clippy Lint 强制拦截，所有锁与 IO 均返回结构化 `GuardError`。
2. **系统关键资产硬保护**：`domain::safety` 在执行任何终止、禁用、隔离操作前强制拦截核心进程、`/System/**` 与受保护目录。
3. **操作全留痕且可撤销**：每次禁用自启或隔离残留文件均先落隔离区与 `action_rollback_journal`，支持一键原路还原。
4. **零后台遥测**：应用自身不发起任何后台外网遥测请求，所有检测与归属识别均在本地完成；主动 TCP 探活仅在用户点击「一键诊断」时针对手动输入的目标发起一次 3 秒不发载荷的握手测试；Clash/mihomo 控制接口读取严格限制在 `127.0.0.1 / localhost / ::1` 本机回环只读接口；热更新仅在用户于设置页主动点击「检查更新」时访问白名单 HTTPS 更新源。
5. **动态降频低耗**：后台仅每 60s 做一次轻量自启快照比对；前端轮询监听 `document.visibilityState`，隐藏时自动停轮询。
6. **热更新验签与防降级**：所有前端热更新包均经 `Ed25519` 严格签名与 `SHA-256` 校验，强制 `new > active` 且 `minNativeVersion <= nativeVersion`；解压阶段拒绝符号链接、硬链接与路径穿越。
