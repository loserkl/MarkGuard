use std::collections::{BTreeMap, HashSet};

use crate::domain::models::{AppProcessGroup, ProcessEntry};

struct KnownProcessInfo {
    pattern: &'static str,
    category: &'static str,
    description: &'static str,
}

const KNOWN_PROCESSES: &[KnownProcessInfo] = &[
    KnownProcessInfo {
        pattern: "windowserver",
        category: "系统核心",
        description: "macOS 窗口与图形合成核心，内存随打开窗口数量与外接屏分辨率增长",
    },
    KnownProcessInfo {
        pattern: "kernel_task",
        category: "系统核心",
        description: "操作系统内核核心任务，高占用通常为温控散热保护机制",
    },
    KnownProcessInfo {
        pattern: "com.apple.webkit",
        category: "网页渲染",
        description: "macOS Safari / 系统内嵌 WebView 网页渲染与图形子进程",
    },
    KnownProcessInfo {
        pattern: "mds_stores",
        category: "系统索引",
        description: "Spotlight 聚焦搜索索引引擎，大文件变动时会短暂占用磁盘与 CPU",
    },
    KnownProcessInfo {
        pattern: "mdworker",
        category: "系统索引",
        description: "Spotlight 文件内容提取后台工作进程",
    },
    KnownProcessInfo {
        pattern: "mdnsresponder",
        category: "系统网络",
        description: "系统 DNS 域名解析与局域网 Bonjour 设备发现核心",
    },
    KnownProcessInfo {
        pattern: "apsd",
        category: "系统网络",
        description: "Apple 推送通知服务守护进程（负责系统消息与同步唤醒）",
    },
    KnownProcessInfo {
        pattern: "coreaudiod",
        category: "系统硬件",
        description: "系统音频输入输出核心守护进程",
    },
    KnownProcessInfo {
        pattern: "bluetoothd",
        category: "系统硬件",
        description: "蓝牙外设连接与音频传输守护进程",
    },
    KnownProcessInfo {
        pattern: "powerd",
        category: "系统电源",
        description: "电源策略、电池与休眠状态管理核心",
    },
    KnownProcessInfo {
        pattern: "finder",
        category: "系统桌面",
        description: "访达文件管理器与桌面图标宿主进程",
    },
    KnownProcessInfo {
        pattern: "dock",
        category: "系统桌面",
        description: "程序坞、调度中心与桌面切换宿主进程",
    },
    KnownProcessInfo {
        pattern: "navicat",
        category: "数据库工具",
        description: "Navicat 数据库管理客户端及连接会话进程",
    },
    KnownProcessInfo {
        pattern: "dbeaver",
        category: "数据库工具",
        description: "DBeaver 跨平台数据库管理客户端",
    },
    KnownProcessInfo {
        pattern: "datagrip",
        category: "数据库工具",
        description: "JetBrains DataGrip 数据库开发工具",
    },
    KnownProcessInfo {
        pattern: "dbx",
        category: "云端同步",
        description: "云端文件同步或数据辅助服务进程",
    },
    KnownProcessInfo {
        pattern: "wpsoffice",
        category: "文档办公",
        description: "WPS Office 办公套件文档编辑与渲染进程",
    },
    KnownProcessInfo {
        pattern: "sogouinput",
        category: "输入法",
        description: "搜狗输入法后台词库与候选窗渲染服务",
    },
    KnownProcessInfo {
        pattern: "easyconnect",
        category: "企业 VPN",
        description: "深信服 EasyConnect 企业内网 VPN 接入客户端与隧道服务",
    },
    KnownProcessInfo {
        pattern: "atrust",
        category: "企业网络",
        description: "深信服 aTrust 零信任企业安全接入客户端与后台守护进程",
    },
    KnownProcessInfo {
        pattern: "sunlogin",
        category: "远程控制",
        description: "向日葵远程控制客户端与常驻连接服务（不用时建议关闭自启）",
    },
    KnownProcessInfo {
        pattern: "mysqld",
        category: "本地数据库",
        description: "MySQL 本地数据库服务端，非调试期间可按需停止释放常驻内存",
    },
    KnownProcessInfo {
        pattern: "postgres",
        category: "本地数据库",
        description: "PostgreSQL 数据库服务端进程",
    },
    KnownProcessInfo {
        pattern: "redis-server",
        category: "本地数据库",
        description: "Redis 内存键值数据库服务端",
    },
    KnownProcessInfo {
        pattern: "orbstack",
        category: "开发容器",
        description: "OrbStack 轻量 Linux 虚拟机与容器引擎",
    },
    KnownProcessInfo {
        pattern: "docker",
        category: "开发容器",
        description: "Docker 容器引擎与虚拟化守护进程",
    },
    KnownProcessInfo {
        pattern: "idea",
        category: "开发 IDE",
        description: "IntelliJ IDEA 集成开发环境及其索引/语言引擎",
    },
    KnownProcessInfo {
        pattern: "cursor",
        category: "AI 编程工具",
        description: "Cursor AI 代码编辑器及其扩展宿主进程",
    },
    KnownProcessInfo {
        pattern: "visual studio code",
        category: "开发 IDE",
        description: "VS Code 代码编辑器与语言服务扩展进程",
    },
    KnownProcessInfo {
        pattern: "antigravity",
        category: "AI 编程工具",
        description: "Antigravity AI 开发平台、语言引擎与插件宿主",
    },
    KnownProcessInfo {
        pattern: "markvault",
        category: "Mark 家族",
        description: "MarkVault 本地 Markdown 知识库与桌面效率工作台",
    },
    KnownProcessInfo {
        pattern: "mavltbackup",
        category: "Mark 家族",
        description: "MavltBackup 服务器安全备份与运维守护进程",
    },
    KnownProcessInfo {
        pattern: "markguard",
        category: "Mark 家族",
        description: "MarkGuard 本机进程与后台管理应用",
    },
    KnownProcessInfo {
        pattern: "java",
        category: "开发运行环境",
        description: "Java 虚拟机进程（后端服务、构建进程或 IDE 引擎）",
    },
    KnownProcessInfo {
        pattern: "node",
        category: "开发运行环境",
        description: "Node.js 运行时进程（前端开发服务、构建任务或工具 Sidecar）",
    },
    KnownProcessInfo {
        pattern: "python",
        category: "开发运行环境",
        description: "Python 解释器或本地脚本服务进程",
    },
    KnownProcessInfo {
        pattern: "clash",
        category: "网络代理",
        description: "本地网络代理核心与规则分流进程",
    },
    KnownProcessInfo {
        pattern: "mihomo",
        category: "网络代理",
        description: "Mihomo (Clash Meta) 本地网络代理核心",
    },
    KnownProcessInfo {
        pattern: "google chrome",
        category: "浏览器",
        description: "Chrome 浏览器主程序、标签页渲染与扩展进程组",
    },
    KnownProcessInfo {
        pattern: "microsoft edge",
        category: "浏览器",
        description: "Edge 浏览器主程序与标签页渲染进程组",
    },
    KnownProcessInfo {
        pattern: "firefox",
        category: "浏览器",
        description: "Firefox 浏览器及网页内容隔离进程组",
    },
    KnownProcessInfo {
        pattern: "safari",
        category: "浏览器",
        description: "Apple Safari 浏览器应用进程",
    },
    KnownProcessInfo {
        pattern: "lark",
        category: "沟通办公",
        description: "飞书办公客户端及内嵌文档/会议渲染进程",
    },
    KnownProcessInfo {
        pattern: "wechat",
        category: "沟通办公",
        description: "微信桌面端及内置小程序/网页渲染进程",
    },
    KnownProcessInfo {
        pattern: "qq",
        category: "沟通办公",
        description: "QQ 桌面端通讯与多媒体进程",
    },
    KnownProcessInfo {
        pattern: "dingtalk",
        category: "沟通办公",
        description: "钉钉办公沟通客户端",
    },
    KnownProcessInfo {
        pattern: "tencentmeeting",
        category: "音视频会议",
        description: "腾讯会议音视频采集与共享进程",
    },
    KnownProcessInfo {
        pattern: "chatgpt",
        category: "AI 工具",
        description: "ChatGPT 桌面客户端",
    },
];

pub fn describe_process(name: &str, exe_path: &str) -> (String, String) {
    let lower_name = name.to_ascii_lowercase();
    let lower_path = exe_path.to_ascii_lowercase();
    for info in KNOWN_PROCESSES {
        if lower_name.contains(info.pattern) || lower_path.contains(info.pattern) {
            return (info.category.to_string(), info.description.to_string());
        }
    }
    if lower_path.starts_with("/system/library/") || lower_path.starts_with("/usr/libexec/") {
        return (
            "系统服务".to_string(),
            format!("macOS 系统内置守护进程 · {}", compact_dir_hint(exe_path)),
        );
    }
    if lower_path.contains(".app/") {
        return (
            "桌面应用".to_string(),
            format!("第三方桌面应用 · {}", compact_dir_hint(exe_path)),
        );
    }
    if !exe_path.is_empty() {
        return (
            "后台服务".to_string(),
            format!("可执行路径 · {}", compact_dir_hint(exe_path)),
        );
    }
    ("后台进程".to_string(), format!("独立运行进程 · {name}"))
}

fn compact_dir_hint(path: &str) -> String {
    if let Some(idx) = path.find(".app/") {
        return path[..idx + 4].to_string();
    }
    if path.len() > 54 {
        let tail: String = path
            .chars()
            .rev()
            .take(50)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("…{tail}")
    } else {
        path.to_string()
    }
}

/// Extracts top-level macOS `.app` bundle path and display name when available.
pub fn extract_app_bundle(exe_path: &str) -> Option<(String, String)> {
    let idx = exe_path.find(".app/")?;
    let bundle_path = &exe_path[..idx + 4];
    let file_name = bundle_path.rsplit('/').next()?;
    let display = file_name.strip_suffix(".app").unwrap_or(file_name);
    if display.is_empty() {
        return None;
    }
    Some((bundle_path.to_string(), display.to_string()))
}

/// Folds raw OS processes into human-friendly Application / Service groups sorted by physical memory descending.
pub fn group_processes_by_app(
    processes: Vec<ProcessEntry>,
    sleep_blocker_pids: &HashSet<u32>,
) -> Vec<AppProcessGroup> {
    let mut grouped: BTreeMap<String, Vec<ProcessEntry>> = BTreeMap::new();
    let mut meta: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();

    for proc in processes {
        let (key, display_name, bundle_path) =
            if let Some((bpath, bname)) = extract_app_bundle(&proc.exe_path) {
                (
                    format!("app:{}", bpath.to_ascii_lowercase()),
                    bname,
                    Some(bpath),
                )
            } else {
                let normalized = normalize_helper_name(&proc.name);
                (
                    format!("bin:{}", normalized.to_ascii_lowercase()),
                    normalized,
                    None,
                )
            };

        meta.entry(key.clone())
            .or_insert_with(|| (display_name, bundle_path));
        grouped.entry(key).or_default().push(proc);
    }

    let mut groups: Vec<AppProcessGroup> = grouped
        .into_iter()
        .map(|(group_id, mut procs)| {
            procs.sort_by_key(|a| std::cmp::Reverse(a.memory_bytes));
            let (display_name, bundle_path) = meta
                .remove(&group_id)
                .unwrap_or_else(|| (group_id.clone(), None));
            let sample_path = bundle_path
                .as_deref()
                .or_else(|| procs.first().map(|p| p.exe_path.as_str()))
                .unwrap_or("");
            let (category, human_description) = describe_process(&display_name, sample_path);
            let total_memory_bytes = procs.iter().map(|p| p.memory_bytes).sum();
            let total_cpu_percent = procs.iter().map(|p| p.cpu_percent).sum();
            let is_protected = procs.iter().any(|p| p.is_protected);
            let prevents_sleep = procs.iter().any(|p| sleep_blocker_pids.contains(&p.pid));
            let service_id = procs.iter().find_map(|p| p.service_id.clone());
            let service_keep_alive = procs
                .iter()
                .find_map(|p| p.service_keep_alive)
                .or_else(|| service_id.as_ref().map(|_| false));
            let is_suspended = !procs.is_empty() && procs.iter().all(|p| p.is_suspended);
            let pids = procs.iter().map(|p| p.pid).collect();
            let process_count = procs.len();

            AppProcessGroup {
                group_id,
                display_name,
                category,
                bundle_path,
                human_description,
                total_memory_bytes,
                total_cpu_percent,
                process_count,
                is_protected,
                prevents_sleep,
                service_id,
                service_keep_alive,
                is_suspended,
                pids,
                processes: procs,
            }
        })
        .collect();

    groups.sort_by_key(|a| std::cmp::Reverse(a.total_memory_bytes));
    groups
}

fn normalize_helper_name(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "com.apple.WebKit.WebContent" => return "WebKit 网页内容".to_string(),
        "com.apple.WebKit.GPU" => return "WebKit 图形渲染".to_string(),
        "com.apple.WebKit.Networking" => return "WebKit 网络服务".to_string(),
        "com.apple.appkit.xpc.openAndSavePanelService" => return "系统文件面板".to_string(),
        _ => {}
    }
    for suffix in [
        " Helper (Renderer)",
        " Helper (GPU)",
        " Helper (Plugin)",
        " Helper",
    ] {
        if let Some(base) = trimmed.strip_suffix(suffix) {
            if !base.is_empty() {
                return base.to_string();
            }
        }
    }
    trimmed.to_string()
}

/// Maps common developer and system listening ports to concise Chinese labels.
pub fn describe_well_known_port(port: u16, _process_name: &str) -> Option<&'static str> {
    match port {
        22 => Some("SSH 远程"),
        53 => Some("DNS 解析"),
        80 => Some("HTTP"),
        443 => Some("HTTPS"),
        1420 => Some("Tauri Dev"),
        3000 | 3001 => Some("Node / Web 开发"),
        3306 => Some("MySQL"),
        4200 => Some("Angular 开发"),
        5000 => Some("Web / AirPlay"),
        5173 | 5174 => Some("Vite 开发"),
        5432 => Some("PostgreSQL"),
        6379 => Some("Redis"),
        7890 | 7897 => Some("本地代理"),
        8000 | 8080 | 8443 | 8888 => Some("Web / API 服务"),
        9000 => Some("服务管理端口"),
        9222 => Some("Chrome DevTools"),
        11434 => Some("Ollama 模型服务"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

pub fn is_installer_filename(file_name: &str, is_windows: bool) -> Option<&'static str> {
    let lower = file_name.trim().to_ascii_lowercase();
    if is_windows {
        if lower.ends_with(".msi") || lower.ends_with(".msix") || lower.ends_with(".appxbundle") {
            return Some("MSI 安装包");
        }
        if lower.ends_with(".exe") {
            let looks_installer = [
                "setup",
                "install",
                "installer",
                "win64",
                "win32",
                "x64",
                "x86_64",
                "-win",
                "_win",
                "update",
            ]
            .iter()
            .any(|tok| lower.contains(tok));
            return looks_installer.then_some("EXE 安装包");
        }
        if lower.ends_with(".zip") || lower.ends_with(".7z") {
            let looks_archive = [
                "win64",
                "win32",
                "x64",
                "setup",
                "installer",
                "portable",
                "windows",
            ]
            .iter()
            .any(|tok| lower.contains(tok));
            return looks_archive.then_some("安装压缩包");
        }
        return None;
    }

    if lower.ends_with(".dmg") {
        return Some("DMG 镜像");
    }
    if lower.ends_with(".pkg") || lower.ends_with(".mpkg") {
        return Some("PKG 安装包");
    }
    if lower.ends_with(".app.zip") {
        return Some("应用压缩包");
    }
    if lower.ends_with(".zip") {
        let looks_app_zip = [
            "mac",
            "macos",
            "darwin",
            "arm64",
            "aarch64",
            "x64",
            "universal",
            "setup",
            "installer",
        ]
        .iter()
        .any(|tok| lower.contains(tok));
        return looks_app_zip.then_some("应用压缩包");
    }
    None
}

fn canonicalize_app_alias(token: &str) -> &str {
    match token {
        "wechat" | "weixin" | "微信" => "wechat",
        "qq" | "tencentqq" => "qq",
        "neteasemusic" | "cloudmusic" | "网易云音乐" => "neteasemusic",
        "dingtalk" | "钉钉" => "dingtalk",
        "feishu" | "lark" | "飞书" => "feishu",
        "chrome" | "googlechrome" => "googlechrome",
        "vscode" | "vscodeuser" | "visualstudiocode" | "code" => "visualstudiocode",
        "edge" | "microsoftedge" => "microsoftedge",
        "wps" | "wpsoffice" => "wpsoffice",
        "qqmusic" | "qq音乐" => "qqmusic",
        "tencentmeeting" | "wemeet" | "腾讯会议" => "tencentmeeting",
        "baidu" | "baidunetdisk" | "百度网盘" => "baidunetdisk",
        "dockerdesktop" | "docker" => "docker",
        "nodejs" | "node" => "node",
        other => other,
    }
}

pub fn normalize_app_match_token(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    for ext in [
        ".app.zip",
        ".appxbundle",
        ".msix",
        ".msi",
        ".mpkg",
        ".pkg",
        ".dmg",
        ".exe",
        ".lnk",
        ".app",
        ".zip",
        ".7z",
        ".tar.gz",
        ".tar",
        ".gz",
    ] {
        if let Some(stripped) = s.strip_suffix(ext) {
            s = stripped.to_string();
            break;
        }
    }

    let noise = [
        "installer",
        "install",
        "setup",
        "usersetup",
        "aarch64",
        "arm64",
        "x86_64",
        "x86",
        "x64",
        "win64",
        "win32",
        "windows",
        "macos",
        "darwin",
        "mac",
        "osx",
        "win",
        "universal",
        "apple",
        "silicon",
        "intel",
        "release",
        "official",
        "client",
        "desktop",
        "portable",
        "online",
        "offline",
        "stable",
        "beta",
    ];

    let mut kept: Vec<String> = Vec::new();
    for seg in s.split(|c: char| !c.is_alphanumeric() && c.is_ascii()) {
        if seg.is_empty() {
            continue;
        }
        // Keep CJK segments intact while stripping ASCII noise/version tokens
        let is_ascii = seg.is_ascii();
        if is_ascii {
            if noise.contains(&seg) {
                continue;
            }
            if seg.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Some(rest) = seg.strip_prefix('v') {
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
            }
        }
        let mut token = seg.to_string();
        for suffix in [
            "usersetup",
            "installer",
            "install",
            "setup",
            "macos",
            "mac",
            "win64",
            "win32",
            "win",
        ] {
            if let Some(stem) = token.strip_suffix(suffix) {
                let stem_chars = stem.chars().count();
                let is_cjk = !stem.is_ascii();
                if stem_chars >= 3 || (is_cjk && stem_chars >= 1) {
                    token = stem.to_string();
                    break;
                }
            }
        }
        if !token.is_empty() && !noise.contains(&token.as_str()) {
            kept.push(token);
        }
    }

    let joined = kept.join("");
    let compact: String = joined
        .chars()
        .filter(|c| c.is_alphanumeric() || !c.is_ascii())
        .collect();
    let trimmed = compact.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = if trimmed.chars().count() >= 2 {
        trimmed
    } else {
        compact.as_str()
    };
    canonicalize_app_alias(base).to_string()
}

pub fn match_installer_to_installed_app(
    file_name: &str,
    installed_apps: &[(String, String)],
) -> Option<(String, String)> {
    let pkg_tok = normalize_app_match_token(file_name);
    if pkg_tok.chars().count() < 2 {
        return None;
    }

    let mut partial_hit: Option<(String, String)> = None;
    for (app_name, app_path) in installed_apps {
        let app_tok = normalize_app_match_token(app_name);
        if app_tok.chars().count() < 2 {
            continue;
        }
        if pkg_tok == app_tok {
            return Some((app_name.clone(), app_path.clone()));
        }
        if partial_hit.is_none()
            && pkg_tok.chars().count() >= 4
            && app_tok.chars().count() >= 4
            && (pkg_tok.starts_with(&app_tok) || app_tok.starts_with(&pkg_tok))
        {
            partial_hit = Some((app_name.clone(), app_path.clone()));
        }
    }
    partial_hit
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn identifies_common_dev_ports() {
        assert_eq!(describe_well_known_port(5173, "node"), Some("Vite 开发"));
        assert_eq!(describe_well_known_port(3306, "mysqld"), Some("MySQL"));
        assert_eq!(describe_well_known_port(7897, "clash"), Some("本地代理"));
        assert_eq!(describe_well_known_port(49999, "custom"), None);
    }

    #[test]
    fn folds_outermost_macos_app_helpers_into_single_group() {
        let p1 = ProcessEntry {
            pid: 100,
            ppid: 1,
            uid: 501,
            name: "Google Chrome".into(),
            exe_path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
            command: "Google Chrome".into(),
            cpu_percent: 2.5,
            memory_bytes: 200 * 1024 * 1024,
            elapsed: "01:00".into(),
            is_protected: false,
            human_description: None,
            service_id: None,
            service_keep_alive: None,
            is_suspended: false,
        };
        let p2 = ProcessEntry {
            pid: 101,
            ppid: 100,
            uid: 501,
            name: "Google Chrome Helper (Renderer)".into(),
            exe_path: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)".into(),
            command: "Chrome Renderer".into(),
            cpu_percent: 5.0,
            memory_bytes: 300 * 1024 * 1024,
            elapsed: "01:00".into(),
            is_protected: false,
            human_description: None,
            service_id: None,
            service_keep_alive: None,
            is_suspended: false,
        };

        let blockers = HashSet::from([101]);
        let groups = group_processes_by_app(vec![p1, p2], &blockers);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].display_name, "Google Chrome");
        assert_eq!(groups[0].process_count, 2);
        assert_eq!(groups[0].total_memory_bytes, 500 * 1024 * 1024);
        assert!(groups[0].prevents_sleep);
    }

    #[test]
    fn matches_macos_and_windows_installers_to_installed_apps() {
        assert_eq!(
            is_installer_filename("WeChatMac-4.0.dmg", false),
            Some("DMG 镜像")
        );
        assert_eq!(
            is_installer_filename("Docker-arm64.pkg", false),
            Some("PKG 安装包")
        );
        assert_eq!(
            is_installer_filename("VisualStudioCode-darwin-arm64.zip", false),
            Some("应用压缩包")
        );
        assert_eq!(is_installer_filename("notes.zip", false), None);
        assert_eq!(
            is_installer_filename("VSCodeUserSetup-x64-1.96.0.exe", true),
            Some("EXE 安装包")
        );
        assert_eq!(
            is_installer_filename("node-v22.12.0-x64.msi", true),
            Some("MSI 安装包")
        );
        assert_eq!(is_installer_filename("helper.exe", true), None);

        let installed = vec![
            ("微信".to_string(), "/Applications/WeChat.app".to_string()),
            (
                "Visual Studio Code".to_string(),
                "/Applications/Visual Studio Code.app".to_string(),
            ),
            (
                "Node.js".to_string(),
                "C:\\Program Files\\nodejs\\node.exe".to_string(),
            ),
            ("Maccy".to_string(), "/Applications/Maccy.app".to_string()),
        ];
        assert_eq!(
            match_installer_to_installed_app("WeChatMac-4.0.dmg", &installed).map(|(n, _)| n),
            Some("微信".to_string())
        );
        assert_eq!(
            match_installer_to_installed_app("VSCodeUserSetup-x64-1.96.0.exe", &installed)
                .map(|(n, _)| n),
            Some("Visual Studio Code".to_string())
        );
        assert_eq!(
            match_installer_to_installed_app("node-v22.12.0-x64.msi", &installed).map(|(n, _)| n),
            Some("Node.js".to_string())
        );
        assert_eq!(
            match_installer_to_installed_app("Maccy-2.1.0.dmg", &installed).map(|(n, _)| n),
            Some("Maccy".to_string())
        );
        assert_eq!(
            match_installer_to_installed_app("Cyberduck-9.0.dmg", &installed),
            None
        );
        assert_eq!(
            match_installer_to_installed_app("UnknownApp-1.0.dmg", &installed),
            None
        );
    }
}
