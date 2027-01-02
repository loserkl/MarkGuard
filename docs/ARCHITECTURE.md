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
| **L0** | `src-tauri/src/domain/` | 纯 Rust 数据结构（含 `InstallerPackageItem`、`LoginItemEntry`、`FirewallBlockedApp`、`clamshell_keep_awake`、网络 X 光 `NetXraySnapshot`/`ProxyTopology`/`PortOwnerInsight`/`NetDiagnoseReport`、以及 **`service.rs` 统一服务控制领域模型**：`ManagedService`/`ServiceKind`/`RunState`/`AutostartState`/`ServiceAction`/`ServiceActionOutcome`/`ServiceLogChunk`/`ServiceGroup`/`ServiceTimerEntry`）、进程按应用归组算法、常见进程人话词典、常见开发/系统端口语义识别（`describe_well_known_port`）、服务家族分类（`classify_service_family`）、双端安装包文件名识别与已安装应用模糊匹配（`is_installer_filename` / `match_installer_to_installed_app`）、系统关键进程/路径/标签/服务/防火墙目标硬编码保护表（`is_protected_service` + `validate_firewall_target_path` / `is_system_firewall_entry` / `build_windows_firewall_rule_names` / `parse_windows_firewall_rules_json` + 路径分量/大小写无关敏感目录防护）、launchd/Windows/Docker 校验器与纯命令规划器（`validate_launchd_label`/`validate_windows_service_name`/`validate_docker_container_id`/`plan_launchd_action`/`build_launch_agent_plist`/`derive_autostart`/`parse_launchctl_*`/`decode_windows_startup_approved`）、Hosts 严格校验与渲染器（`validate_hosts_entry`/`render_hosts_file`）、端口与外连风险评级、网络分流 X 光纯规则引擎（R1–R11）。**零 OS API / 零 IO / 零 UI 依赖**。 |
| **L1** | `src-tauri/src/platform/` | 跨平台 `PlatformProbe` Trait + 统一超时子进程执行器 `run_cmd_timeout` / 无僵尸派生 `spawn_detached`（Windows 自动附加 `CREATE_NO_WINDOW`）+ 共享 Docker 容器只读/启停/重启策略适配，按 `cfg(target_os)` 分发至 `macos/{mod,launchd,storage,network,system}.rs`（5 模块，含 `launchd.rs` 基于 `launchctl list/print-disabled/print/bootstrap/bootout/kickstart/enable/disable` 的无损服务启停与自启控制、LaunchDaemon 合并单次授权、异步签名预热、按需 `System Events` 登录项读取/移除、基于暂存文件的固定提权 Hosts 写入、`bootstrap_user_launch_agent`、`SIGSTOP/SIGCONT` 进程冻结、基于原生 `socketfilterfw` 含 Bundle ID 解析与符号链接规范化的应用/服务入站网络禁用/放行/移除规则，以及 `pmset -a disablesleep` 合盖息屏、网络 X 光探针）与双端对等能力的 `windows.rs` + `windows_services.rs`（`Win32_Service` + `sc.exe` + UAC 提权、`Get-ScheduledTask`/`schtasks`、`StartupApproved` 无损自启开关、注册表 Run 备份隔离还原、UAC Hosts 写入、Windows Defender 原生防火墙 `MarkGuard Block [OUT]/[IN]` 双向应用/服务网络禁启与移除规则，以及电池/电源/网络 X 光探针）。内置有界 `icon_cache`（128 项）、`sig_cache`（512 项）与 15s `muted_cache`，全部系统工具调用采用固定白名单参数与规范化路径/IP 校验。 |
| **L2** | `src-tauri/src/storage/` | 捆绑版 `rusqlite`（WAL 模式 + `foreign_keys=ON` + `busy_timeout=5000` + Unix `0600` 权限），只增不改表结构：`startup_snapshots`、`sentinel_events`（复用记录网络拓扑变更 `net_*`、定时停服 `service_timer_stopped` 与服务异常/崩溃循环告警 `service_unexpected_stop`/`service_crash_loop`）、`action_rollback_journal`（含无文件自启切换 `service_autostart`、应用/服务禁网 `firewall_block`、Hosts 修改备份 `edit_hosts`、新建服务回滚 `create_service` 与 Windows 注册表值备份；未知状态映射为 `Unknown` 拒绝误操作）、`network_daily_stats`（本地日期 7 日聚合 + 批量事务写入）、`app_prefs`（含本机回环 Clash/mihomo 配置、置顶常用服务 `pinned_service_ids`、自定义服务组 `service_groups`、损坏 JSON 自动备份与一次性迁移标记 `migr_markguard_path_v1`）、`battery_health_daily`、**`service_action_log`**（服务操作审计历史）、**`service_timers`**（定时自动停止持久化表），并内置周期性保留清理策略。 |
| **L2** | `src-tauri/src/quarantine/` | 安全隔离区 `~/.markguard/quarantine/<rollback_id>/`，规范化路径防逃逸校验（`ensure_inside_vault`）+ 跨设备原子移动/完整性复核 + 深度上限（64）+ `mv -n` 防覆盖 + 还原前受保护路径二次复查 + 内存字节快照隔离（`stash_bytes`）+ SHA-256 校验 + 一键原路还原，严禁静默 `rm -rf`。 |
| **L2** | `src-tauri/src/geoip/` | 离线 IP 分类引擎（回环、局域网、`198.18.0.0/15` Fake-IP 代理网段、常见主流云厂商/DNS CIDR 画像）。 |
| **L3** | `src-tauri/src/services/` | 采样与速率差分计算、短 TTL 合并缓存（`processes_cache` 2s / `ports_cache` 3s / `sleep_cache` 4s / `services_cache` 5s 单飞 / `startup_cache` 30s / `diagnostics_cache` 30s / `net_xray_cache` 10s / `docker_ports_cache` 30s / `tray_net_cache` 15s；失败不覆写空缓存）、**统一服务控制编排器 `service_ctl.rs`**（服务端重查目标、保护/能力守卫、操作后 3s 真实状态轮询验证、KeepAlive/进程/端口归属注解、单次提权批量执行与逆序停止、服务端路径解析日志尾读、回环端口探活、定时自动停止、`register_process_as_service` 向导与自启撤销回滚）、60s 低开销哨兵（隔离错误域 + 定时停服检查 + 自启服务意外停止与崩溃循环告警）、脱敏诊断报告导出（`export_diagnostic_report`）、网络 X 光诊断编排（`checkup.rs`）、合盖息屏守护状态机、双端防休眠（绑定自身 PID `-w` 及退出清理）、一键安全体检评分及受 L0 护栏约束的操作执行器（含进程暂停/恢复与 Hosts 备份写入）。 |
| **L4** | `src-tauri/src/commands.rs` & `tray.rs` | 极薄全异步 IPC 路由（全部经 `tokio::task::spawn_blocking`，含原有指令以及服务与日常控制指令 `list_services` / `service_action` / `service_action_batch` / `get_service_state` / `get_service_logs` / `get_service_history` / `probe_port_ready` / `suspend_process` / `suspend_app_group` / `schedule_service_stop` / `cancel_service_timer` / `list_service_timers` / `save_hosts_entries` / `list_login_items` / `remove_login_item` / `register_process_as_service` / `export_diagnostic_report` / `remove_app_firewall_rule`）、内容哈希去重的原生托盘菜单（避免频繁重建打断菜单操作）+ 「常用服务」子菜单一键启停、托盘网络 X 光快查与快捷诊断事件、macOS 原生 Carbon 全局唤起快捷键，以及 OS 文件锁单实例保护（`~/.markguard/instance.lock`）。 |
| **L4** | `src-tauri/src/updater.rs` | 手动触发的 Ed25519 签名验证前端热更新引擎 + `markguard://` 自定义本地协议服务（macOS `markguard://localhost` / Windows `http://markguard.localhost`）。优先加载 `~/.markguard/web-bundles/<ver>/` 中验签通过的前端包，缺失或主程序升级后自动回退至内置 `dist/`；支持 GitHub Releases（`loserkl/MarkGuard`）主源 + Gitee Releases 备用源，仅允许 HTTPS 白名单域名、限制压缩与解压体积、拦截路径穿越与符号链接。 |
| **L4** | `src/` | React 19 + TS + Tailwind + Studio Design System v1（`tokens.css` 四层磨砂瓷白景深 + `--frost-grain` 细颗粒纹理 + `ui/` 原子原语含统一视口防裁切且支持键盘导航与模态框兼容的全局右键菜单引擎 `ContextMenu`、通用表格原语 `TableKit`（`useTableSort` 持久化排序、`SortableHeader`、`TablePagination`、`SearchInput`）、支持撤销动作与悬停暂停的 `Toast`、三选项 `ConfirmDialog`、`InspectorPager` + `lib/platform.ts` 双端快捷键/文件管理器文案、Schema 版本化持久化与统一剪贴板 `copyPlainText` + `hooks/useKeyboardNav.ts` 列表 `↑/↓` 导航与自动滚入可视区 + `views/startup/{ServicesTab,ServiceRow,ServiceDrawer,useServices,serviceUtils}` 服务与自启管理器 + 跨视图 KeepAlive 进程/端口联动、进程冻结与注册服务向导、Hosts 编辑器、审计「最近操作」时间线与详情检查器、工具箱常用开发端口速查、全应用 8 大视图统一列头排序/分页与右键上下文菜单及动作化 `⌘K` 命令面板）。前端图标采用有界 LRU（600 项、失配 30s TTL、渲染期零写操作），主窗切回前台立即刷新、隐藏时暂停高频轮询。 |

## 3. 安全不变量

1. **零 `.unwrap()` / `.expect()` 生产代码**：通过 Cargo/Crate Clippy Lint 强制拦截，所有锁与 IO 均返回结构化 `GuardError`。
2. **系统关键资产硬保护**：`domain::safety` 在执行任何终止、禁用、隔离操作前强制拦截核心进程、`/System/**` 与受保护目录。
3. **操作全留痕且可撤销**：每次禁用自启或隔离残留文件均先落隔离区与 `action_rollback_journal`，支持一键原路还原。
4. **零后台遥测**：应用自身不发起任何后台外网遥测请求，所有检测与归属识别均在本地完成；主动 TCP 探活仅在用户点击「一键诊断」时针对手动输入的目标发起一次 3 秒不发载荷的握手测试；Clash/mihomo 控制接口读取严格限制在 `127.0.0.1 / localhost / ::1` 本机回环只读接口；热更新仅在用户于设置页主动点击「检查更新」时访问白名单 HTTPS 更新源。
5. **动态降频低耗**：后台仅每 60s 做一次轻量自启快照比对；前端轮询监听 `document.visibilityState`，隐藏时自动停轮询。
6. **热更新验签与防降级**：所有前端热更新包均经 `Ed25519` 严格签名与 `SHA-256` 校验，强制 `new > active` 且 `minNativeVersion <= nativeVersion`；解压阶段拒绝符号链接、硬链接与路径穿越。
