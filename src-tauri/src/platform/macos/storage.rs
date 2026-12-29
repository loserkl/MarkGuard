use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use sysinfo::ProcessesToUpdate;

use super::{humanize_startup_label, now_unix_secs, MacOsPlatform};
use crate::domain::dictionary::{is_installer_filename, match_installer_to_installed_app};
use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppResidueGroup, DevArtifactItem, DirectoryUsageEntry, DirectoryUsageSnapshot, DiskVolumeInfo,
    DuplicateFileGroup, DuplicateFileMember, DuplicateScanSnapshot, InstalledAppSummary,
    InstallerPackageItem, LargeFileItem, MountedVolumeInfo, ResidueEntry, ResidueKind,
    StorageCleanCategory, StorageCleanItem, StorageInsightSnapshot, TrashSummary,
};
use crate::domain::safety::is_protected_path;
use crate::platform::PlatformProbe;

impl MacOsPlatform {
    pub(super) fn scan_app_residues_impl(&self) -> GuardResult<Vec<AppResidueGroup>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };
        let apps = Self::installed_applications();
        let mut installed_tokens: HashSet<String> = HashSet::new();
        for (name, bid, _) in &apps {
            installed_tokens.insert(name.to_ascii_lowercase());
            if let Some(b) = bid {
                installed_tokens.insert(b.to_ascii_lowercase());
            }
        }

        let roots: &[(ResidueKind, &str, bool, Option<&str>)] = &[
            (ResidueKind::Caches, "Library/Caches", true, None),
            (ResidueKind::Logs, "Library/Logs", true, None),
            (
                ResidueKind::SavedState,
                "Library/Saved Application State",
                true,
                None,
            ),
            (
                ResidueKind::AppSupport,
                "Library/Application Support",
                false,
                Some("包含应用核心配置或本地数据，请确认不再需要后再勾选"),
            ),
            (
                ResidueKind::Preferences,
                "Library/Preferences",
                false,
                Some("包含软件偏好设置文件"),
            ),
        ];

        // Collect all candidate Library items once (shallow top-level scan for speed)
        let mut library_entries: Vec<(String, PathBuf, ResidueKind, bool, Option<String>)> =
            Vec::new();
        for &(kind, rel, default_sel, caution) in roots {
            let dir = home.join(rel);
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let path = entry.path();
                if is_protected_path(&path, Some(&home)) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                let lower = fname.to_ascii_lowercase();
                if lower.starts_with("com.apple.")
                    || lower == "apple"
                    || lower == "cloudkit"
                    || lower == "mobileSync"
                    || lower.starts_with("com.mark.guard")
                    || lower.starts_with("com.mavlt.guard")
                {
                    continue;
                }
                library_entries.push((
                    fname,
                    path,
                    kind,
                    default_sel,
                    caution.map(ToString::to_string),
                ));
            }
        }

        let mut matched_paths: HashSet<PathBuf> = HashSet::new();
        let mut groups: Vec<AppResidueGroup> = Vec::new();

        for (app_name, bundle_id, app_path) in apps {
            let name_lower = app_name.to_ascii_lowercase();
            let bid_lower = bundle_id.as_deref().map(str::to_ascii_lowercase);
            let mut entries = Vec::new();

            for (fname, path, kind, default_sel, caution) in &library_entries {
                let fl = fname.to_ascii_lowercase();
                let matched = (fl == name_lower)
                    || bid_lower
                        .as_deref()
                        .map(|b| {
                            fl == b || fl == format!("{b}.plist") || fl == format!("{b}.savedstate")
                        })
                        .unwrap_or(false);
                if matched {
                    matched_paths.insert(path.clone());
                    let size_bytes = bounded_dir_size(path, 0);
                    if size_bytes > 0 {
                        entries.push(ResidueEntry {
                            path: path.to_string_lossy().into_owned(),
                            kind: *kind,
                            size_bytes,
                            default_selected: *default_sel,
                            caution_note: caution.clone(),
                        });
                    }
                }
            }

            if !entries.is_empty() {
                let total_size_bytes = entries.iter().map(|e| e.size_bytes).sum();
                groups.push(AppResidueGroup {
                    id: format!("app:{}", bundle_id.as_deref().unwrap_or(&app_name)),
                    app_name,
                    bundle_id,
                    app_path: Some(app_path),
                    is_orphan: false,
                    total_size_bytes,
                    entries,
                });
            }
        }

        // Conservative orphan detection: only reverse-DNS bundle-style folders in Caches/SavedState
        // whose bundle prefix is NOT Apple and NOT matched to any installed application.
        let mut orphan_buckets: HashMap<String, Vec<ResidueEntry>> = HashMap::new();
        for (fname, path, kind, _, caution) in &library_entries {
            if matched_paths.contains(path) {
                continue;
            }
            if !matches!(kind, ResidueKind::Caches | ResidueKind::SavedState) {
                continue;
            }
            let cleaned = fname
                .trim_end_matches(".savedState")
                .trim_end_matches(".plist");
            if !looks_like_third_party_bundle_id(cleaned) {
                continue;
            }
            let lower = cleaned.to_ascii_lowercase();
            if installed_tokens
                .iter()
                .any(|tok| tok.len() >= 4 && (lower.contains(tok) || tok.contains(&lower)))
            {
                continue;
            }
            let size_bytes = bounded_dir_size(path, 0);
            if size_bytes < 64 * 1024 {
                continue;
            }
            orphan_buckets
                .entry(cleaned.to_string())
                .or_default()
                .push(ResidueEntry {
                    path: path.to_string_lossy().into_owned(),
                    kind: *kind,
                    size_bytes,
                    default_selected: true,
                    caution_note: caution.clone(),
                });
        }

        for (bid, entries) in orphan_buckets {
            let total_size_bytes = entries.iter().map(|e| e.size_bytes).sum();
            groups.push(AppResidueGroup {
                id: format!("orphan:{bid}"),
                app_name: humanize_startup_label(&bid),
                bundle_id: Some(bid),
                app_path: None,
                is_orphan: true,
                total_size_bytes,
                entries,
            });
        }

        groups.sort_by(|a, b| {
            b.is_orphan
                .cmp(&a.is_orphan)
                .then_with(|| b.total_size_bytes.cmp(&a.total_size_bytes))
        });
        Ok(groups)
    }

    pub(super) fn get_disk_volume_impl(&self) -> DiskVolumeInfo {
        let target = if Path::new("/System/Volumes/Data").exists() {
            "/System/Volumes/Data"
        } else {
            "/"
        };
        // Zero-fork native libc::statvfs (~10 microseconds)
        if let Some(vol) = native_statvfs(target) {
            return vol;
        }
        let out = Self::run_cmd("/bin/df", &["-k", target]).unwrap_or_default();
        parse_macos_df(&out, target)
    }

    pub(super) fn scan_storage_insights_impl(
        &self,
        min_large_mb: u64,
        large_scope: &str,
    ) -> GuardResult<StorageInsightSnapshot> {
        let volume = self.get_disk_volume();
        let Some(home) = dirs::home_dir() else {
            return Ok(StorageInsightSnapshot {
                volume,
                categories: Vec::new(),
                large_files: Vec::new(),
                total_cleanable_bytes: 0,
                trash_summary: None,
                captured_at: chrono::Utc::now().to_rfc3339(),
            });
        };

        struct CleanTargetSpec {
            id: &'static str,
            name: &'static str,
            desc: &'static str,
            rel: &'static str,
            safe_default: bool,
            caution: Option<&'static str>,
        }

        let mut categories = Vec::new();

        // 1. Safe child-level cleanup directories (parent itself is protected by OS/safety rules)
        let child_targets: &[CleanTargetSpec] = &[
            CleanTargetSpec {
                id: "app-caches",
                name: "应用缓存",
                desc: "浏览器、桌面软件的临时缓存，清理后会在下次打开时自动重建",
                rel: "Library/Caches",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "app-logs",
                name: "运行日志与诊断记录",
                desc: "软件历史运行日志与崩溃诊断文件",
                rel: "Library/Logs",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "xcode-derived",
                name: "Xcode 编译产物",
                desc: "DerivedData 临时编译缓存，常占数 GB 至数十 GB 空间",
                rel: "Library/Developer/Xcode/DerivedData",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "xcode-sim-caches",
                name: "iOS 模拟器缓存",
                desc: "CoreSimulator 运行缓存文件，不影响已安装的模拟器系统",
                rel: "Library/Developer/CoreSimulator/Caches",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "trash",
                name: "废纸篓",
                desc: "已拖入废纸篓但尚未清空的文件",
                rel: ".Trash",
                safe_default: false,
                caution: Some("清空前请确认废纸篓中没有误删的重要文件"),
            },
        ];

        for spec in child_targets {
            let dir = home.join(spec.rel);
            if !dir.is_dir() {
                continue;
            }
            let Ok(entries_iter) = fs::read_dir(&dir) else {
                continue;
            };
            let mut items = Vec::new();
            let mut total_size = 0u64;
            for entry in entries_iter.flatten() {
                let p = entry.path();
                if is_protected_path(&p, Some(&home)) {
                    continue;
                }
                let raw_name = entry.file_name().to_string_lossy().into_owned();
                let fname = raw_name.to_ascii_lowercase();
                if fname.starts_with("com.apple.")
                    || fname == "apple"
                    || fname == "cloudkit"
                    || fname == "homebrew"
                    || fname.starts_with("com.mark.guard")
                    || fname.starts_with("com.mavlt.guard")
                {
                    continue;
                }
                let sz = bounded_dir_size(&p, 0);
                if sz >= 128 * 1024 {
                    total_size = total_size.saturating_add(sz);
                    items.push(StorageCleanItem {
                        name: raw_name,
                        path: p.to_string_lossy().into_owned(),
                        size_bytes: sz,
                    });
                }
            }
            if total_size > 0 && !items.is_empty() {
                items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
                let clean_paths: Vec<String> = items.iter().map(|i| i.path.clone()).collect();
                let item_count = items.len();
                items.truncate(30);
                categories.push(StorageCleanCategory {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    description: spec.desc.to_string(),
                    path: dir.to_string_lossy().into_owned(),
                    size_bytes: total_size,
                    item_count,
                    safe_by_default: spec.safe_default,
                    caution_note: spec.caution.map(ToString::to_string),
                    clean_paths,
                    entries: items,
                });
            }
        }

        // 2. Old installer images (.dmg / .pkg) lingering in ~/Downloads
        let downloads_dir = home.join("Downloads");
        if downloads_dir.is_dir() {
            if let Ok(entries_iter) = fs::read_dir(&downloads_dir) {
                let mut installer_items = Vec::new();
                let mut total_size = 0u64;
                for entry in entries_iter.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(str::to_ascii_lowercase)
                        .unwrap_or_default();
                    if !matches!(ext.as_str(), "dmg" | "pkg" | "mpkg") {
                        continue;
                    }
                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    if sz >= 1024 * 1024 {
                        total_size = total_size.saturating_add(sz);
                        installer_items.push(StorageCleanItem {
                            name: entry.file_name().to_string_lossy().into_owned(),
                            path: p.to_string_lossy().into_owned(),
                            size_bytes: sz,
                        });
                    }
                }
                if total_size > 0 && !installer_items.is_empty() {
                    installer_items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
                    let clean_paths: Vec<String> =
                        installer_items.iter().map(|i| i.path.clone()).collect();
                    let item_count = installer_items.len();
                    installer_items.truncate(30);
                    categories.push(StorageCleanCategory {
                        id: "old-installers".to_string(),
                        name: "已下载安装包 (.dmg / .pkg)".to_string(),
                        description: "软件安装完成后通常不再需要的磁盘映像与安装包".to_string(),
                        path: downloads_dir.to_string_lossy().into_owned(),
                        size_bytes: total_size,
                        item_count,
                        safe_by_default: true,
                        caution_note: Some(
                            "如需保留离线安装镜像，可展开取消勾选对应文件".to_string(),
                        ),
                        clean_paths,
                        entries: installer_items,
                    });
                }
            }
        }

        // 3. Direct developer & safe IM cache directories (never touching chat databases!)
        let direct_targets: &[CleanTargetSpec] = &[
            CleanTargetSpec {
                id: "homebrew-cache",
                name: "Homebrew 安装包缓存",
                desc: "brew 下载遗留的历史源码包与 bottle 压缩包",
                rel: "Library/Caches/Homebrew",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "npm-cache",
                name: "npm 下载缓存",
                desc: "Node.js 包管理器本地缓存，清理后按需重新拉取",
                rel: ".npm/_cacache",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "pnpm-store",
                name: "pnpm 全局缓存仓库",
                desc: "pnpm 本地共享包缓存，清理后下次 install 将重新拉取",
                rel: "Library/pnpm/store",
                safe_default: false,
                caution: Some("清理后下次执行 pnpm install 需重新下载依赖"),
            },
            CleanTargetSpec {
                id: "yarn-cache",
                name: "Yarn 下载缓存",
                desc: "Yarn 包管理器本地离线缓存",
                rel: "Library/Caches/Yarn",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "cargo-cache",
                name: "Cargo Crate 缓存",
                desc: "Rust 依赖压缩包缓存（不影响已编译的二进制）",
                rel: ".cargo/registry/cache",
                safe_default: false,
                caution: Some("清理后下次 Rust 编译需重新从镜像拉取 crate"),
            },
            CleanTargetSpec {
                id: "pip-cache",
                name: "Python pip 缓存",
                desc: "pip 本地下载的 wheel 缓存包",
                rel: ".cache/pip",
                safe_default: true,
                caution: None,
            },
            CleanTargetSpec {
                id: "gradle-cache",
                name: "Gradle 构建缓存",
                desc: "Java / Android 项目历史 Gradle 依赖缓存",
                rel: ".gradle/caches",
                safe_default: false,
                caution: Some("清理后下次 Gradle 构建需重新下载依赖"),
            },
            CleanTargetSpec {
                id: "wechat-cache",
                name: "微信临时缓存",
                desc: "微信沙盒临时缓存目录（仅清理 Caches，绝不触碰聊天记录）",
                rel: "Library/Containers/com.tencent.xinWeChat/Data/Library/Caches",
                safe_default: true,
                caution: None,
            },
        ];

        for spec in direct_targets {
            let dir = home.join(spec.rel);
            if !dir.is_dir() || is_protected_path(&dir, Some(&home)) {
                continue;
            }
            let sz = bounded_dir_size(&dir, 0);
            if sz >= 1024 * 1024 {
                let path_str = dir.to_string_lossy().into_owned();
                categories.push(StorageCleanCategory {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    description: spec.desc.to_string(),
                    path: path_str.clone(),
                    size_bytes: sz,
                    item_count: 1,
                    safe_by_default: spec.safe_default,
                    caution_note: spec.caution.map(ToString::to_string),
                    clean_paths: vec![path_str.clone()],
                    entries: vec![StorageCleanItem {
                        name: spec.name.to_string(),
                        path: path_str,
                        size_bytes: sz,
                    }],
                });
            }
        }

        categories.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        let total_cleanable_bytes = categories.iter().map(|c| c.size_bytes).sum();

        // 4. Large files filtered by user-selected scope & size threshold
        let min_bytes = min_large_mb.clamp(10, 10_240).saturating_mul(1024 * 1024);
        let mut large_files = Vec::new();
        let search_roots: Vec<(&str, &str)> = match large_scope {
            "documents" => vec![("Documents", "文稿")],
            "home" => vec![
                ("Downloads", "下载"),
                ("Desktop", "桌面"),
                ("Documents", "文稿"),
                ("Movies", "影片"),
                ("Music", "音乐"),
                ("Pictures", "图片"),
            ],
            _ => vec![("Downloads", "下载"), ("Desktop", "桌面")],
        };

        for (rel, label) in search_roots {
            collect_large_files(&home.join(rel), label, min_bytes, 0, &mut large_files);
        }
        large_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        large_files.truncate(40);

        let trash_summary = collect_trash_summary(&home.join(".Trash"));

        Ok(StorageInsightSnapshot {
            volume,
            categories,
            large_files,
            total_cleanable_bytes,
            trash_summary,
            captured_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    pub(super) fn inspect_directory_usage_impl(
        &self,
        path: Option<&str>,
    ) -> GuardResult<DirectoryUsageSnapshot> {
        let Some(home) = dirs::home_dir() else {
            return Err(GuardError::NotFound("无法定位当前用户主目录".to_string()));
        };
        let target = match path {
            Some(p) if !p.trim().is_empty() => {
                let trimmed = p.trim();
                if trimmed == "~" {
                    home.clone()
                } else if let Some(rest) = trimmed.strip_prefix("~/") {
                    home.join(rest)
                } else {
                    PathBuf::from(trimmed)
                }
            }
            _ => home.clone(),
        };
        let canonical = fs::canonicalize(&target).unwrap_or(target);
        let allowed_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        let allowed_apps = PathBuf::from("/Applications");
        if !canonical.starts_with(&allowed_home) && !canonical.starts_with(&allowed_apps) {
            return Err(GuardError::UnsafePath(
                "仅支持透视当前用户主目录与应用程序目录内的空间占用".to_string(),
            ));
        }
        if !canonical.is_dir() {
            return Err(GuardError::NotFound(
                canonical.to_string_lossy().into_owned(),
            ));
        }

        let mut raw_entries: Vec<(String, PathBuf, u64, bool)> = Vec::new();
        let Ok(read_dir) = fs::read_dir(&canonical) else {
            return Err(GuardError::ProbeFailed(
                "没有权限读取该目录（可在系统设置 → 隐私与安全性中授权）".to_string(),
            ));
        };

        for entry in read_dir.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".DS_Store" || name == ".localized" {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            let sz = if is_dir {
                bounded_dir_size(&p, 0)
            } else {
                meta.len()
            };
            if sz >= 64 * 1024 {
                raw_entries.push((name, p, sz, is_dir));
            }
        }

        raw_entries.sort_by_key(|item| std::cmp::Reverse(item.2));
        let total_bytes: u64 = raw_entries.iter().map(|i| i.2).sum();
        let entries = raw_entries
            .into_iter()
            .take(40)
            .map(|(name, p, size_bytes, is_dir)| {
                let share_percent = if total_bytes > 0 {
                    (size_bytes as f64 / total_bytes as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let protected = is_protected_path(&p, Some(&home));
                DirectoryUsageEntry {
                    name,
                    path: p.to_string_lossy().into_owned(),
                    size_bytes,
                    share_percent,
                    is_dir,
                    is_protected: protected,
                }
            })
            .collect();

        let parent_path = if canonical == allowed_home || canonical == allowed_apps {
            None
        } else {
            canonical.parent().map(|p| p.to_string_lossy().into_owned())
        };
        let display_name = if canonical == allowed_home {
            "主目录 (~)".to_string()
        } else {
            canonical
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("目录")
                .to_string()
        };

        Ok(DirectoryUsageSnapshot {
            current_path: canonical.to_string_lossy().into_owned(),
            parent_path,
            display_name,
            total_bytes,
            entries,
        })
    }

    pub(super) fn list_installed_apps_impl(&self) -> GuardResult<Vec<InstalledAppSummary>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };

        // Gather running app bundle roots from active processes
        let mut running_bundles: HashSet<String> = HashSet::new();
        if let Ok(mut sys) = self.lock_sys() {
            sys.refresh_processes(ProcessesToUpdate::All, false);
            for p in sys.processes().values() {
                if let Some(exe) = p.exe() {
                    if let Some(root) = resolve_app_bundle_root(&exe.to_string_lossy()) {
                        running_bundles.insert(root.to_string_lossy().to_ascii_lowercase());
                    }
                }
            }
        }

        // Index user ~/Library subdirectories once for fast matching
        let library_roots: Vec<(PathBuf, ResidueKind, bool, Option<&str>)> = vec![
            (
                home.join("Library/Application Support"),
                ResidueKind::AppSupport,
                false,
                Some("可能包含账号数据或本地数据库，清理前请确认"),
            ),
            (home.join("Library/Caches"), ResidueKind::Caches, true, None),
            (
                home.join("Library/Preferences"),
                ResidueKind::Preferences,
                false,
                Some("包含软件偏好设置"),
            ),
            (home.join("Library/Logs"), ResidueKind::Logs, true, None),
            (
                home.join("Library/Containers"),
                ResidueKind::Containers,
                false,
                Some("沙盒容器目录，可能保存本地文件"),
            ),
            (
                home.join("Library/Saved Application State"),
                ResidueKind::SavedState,
                true,
                None,
            ),
            (
                home.join("Library/LaunchAgents"),
                ResidueKind::LaunchAgent,
                true,
                None,
            ),
        ];

        let mut library_entries: Vec<(String, PathBuf, ResidueKind, bool, Option<String>)> =
            Vec::new();
        for (root, kind, default_sel, caution) in &library_roots {
            if let Ok(read_dir) = fs::read_dir(root) {
                for entry in read_dir.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    library_entries.push((
                        fname,
                        entry.path(),
                        *kind,
                        *default_sel,
                        caution.map(ToString::to_string),
                    ));
                }
            }
        }

        let mut apps = Vec::new();
        for dir in [PathBuf::from("/Applications"), home.join("Applications")] {
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("app") {
                    continue;
                }
                let fallback_name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string();
                let (plist_name, bundle_id, version) = read_app_plist_meta(&p);
                let name = plist_name.unwrap_or(fallback_name);
                if name.eq_ignore_ascii_case("MarkGuard") || name.eq_ignore_ascii_case("MavltGuard")
                {
                    continue;
                }

                let app_path_str = p.to_string_lossy().into_owned();
                let is_running = running_bundles.contains(&app_path_str.to_ascii_lowercase());
                let app_size_bytes = bounded_dir_size(&p, 0);

                let name_lower = name.to_ascii_lowercase();
                let stem_lower = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let bid_lower = bundle_id.as_deref().map(str::to_ascii_lowercase);

                let mut related_entries = Vec::new();
                for (fname, lpath, kind, default_sel, caution) in &library_entries {
                    let fl = fname.to_ascii_lowercase();
                    let matched = fl == name_lower
                        || (!stem_lower.is_empty() && fl == stem_lower)
                        || bid_lower
                            .as_deref()
                            .map(|b| {
                                fl == b
                                    || fl == format!("{b}.plist")
                                    || fl == format!("{b}.savedstate")
                            })
                            .unwrap_or(false);
                    if matched {
                        let sz = bounded_dir_size(lpath, 0);
                        if sz > 0 {
                            related_entries.push(ResidueEntry {
                                path: lpath.to_string_lossy().into_owned(),
                                kind: *kind,
                                size_bytes: sz,
                                default_selected: *default_sel,
                                caution_note: caution.clone(),
                            });
                        }
                    }
                }
                related_entries.sort_by_key(|e| std::cmp::Reverse(e.size_bytes));
                let data_size_bytes: u64 = related_entries.iter().map(|e| e.size_bytes).sum();
                let total_size_bytes = app_size_bytes.saturating_add(data_size_bytes);
                let can_uninstall = !is_protected_path(&p, Some(&home));
                let requires_elevation = {
                    use std::os::unix::fs::MetadataExt;
                    let current_uid = unsafe { libc::getuid() };
                    fs::metadata(&p)
                        .map(|m| m.uid() != current_uid)
                        .unwrap_or(false)
                };

                apps.push(InstalledAppSummary {
                    id: format!(
                        "installed:{}",
                        bundle_id.as_deref().unwrap_or(&app_path_str)
                    ),
                    name,
                    bundle_id,
                    version,
                    app_path: app_path_str,
                    app_size_bytes,
                    data_size_bytes,
                    total_size_bytes,
                    is_running,
                    can_uninstall,
                    requires_elevation,
                    related_entries,
                });
            }
        }

        apps.sort_by_key(|a| std::cmp::Reverse(a.total_size_bytes));
        Ok(apps)
    }

    pub(super) fn scan_dev_artifacts_impl(
        &self,
        custom_root: Option<&str>,
    ) -> GuardResult<Vec<DevArtifactItem>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };
        let roots: Vec<PathBuf> = if let Some(custom) = custom_root.filter(|s| !s.trim().is_empty())
        {
            let p = PathBuf::from(custom.trim());
            if !p.is_dir() {
                return Err(GuardError::NotFound(custom.to_string()));
            }
            vec![p]
        } else {
            [
                home.join("Projects"),
                home.join("Code"),
                home.join("code"),
                home.join("workspace"),
                home.join("dev"),
                home.join("Documents"),
                home.join("Desktop"),
                PathBuf::from("/Applications/data"),
            ]
            .into_iter()
            .filter(|p| p.is_dir())
            .collect()
        };

        let now_secs = now_unix_secs();
        let mut seen = HashSet::new();
        let mut results = Vec::new();
        for root in roots {
            let canonical = fs::canonicalize(&root).unwrap_or(root);
            if !seen.insert(canonical.clone()) {
                continue;
            }
            collect_dev_artifacts(&canonical, 0, now_secs, &mut results);
        }
        results.sort_by_key(|item| std::cmp::Reverse(item.size_bytes));
        results.truncate(60);
        Ok(results)
    }

    pub(super) fn scan_duplicate_files_impl(
        &self,
        scope: &str,
        min_mb: u64,
    ) -> GuardResult<DuplicateScanSnapshot> {
        let Some(home) = dirs::home_dir() else {
            return Ok(DuplicateScanSnapshot {
                groups: Vec::new(),
                total_duplicate_files: 0,
                total_reclaimable_bytes: 0,
                scanned_files: 0,
            });
        };
        let min_bytes = min_mb.clamp(1, 5120).saturating_mul(1024 * 1024);
        let search_roots: Vec<(&str, &str)> = match scope {
            "documents" => vec![("Documents", "文稿")],
            "home" => vec![
                ("Downloads", "下载"),
                ("Desktop", "桌面"),
                ("Documents", "文稿"),
                ("Movies", "影片"),
                ("Pictures", "图片"),
            ],
            _ => vec![("Downloads", "下载"), ("Desktop", "桌面")],
        };

        // Stage 1: Group candidate files by exact byte size (zero file reads)
        type DupCandidate = (PathBuf, String, u64);
        let mut by_size: HashMap<u64, Vec<DupCandidate>> = HashMap::new();
        let mut scanned_files = 0usize;
        for (rel, label) in search_roots {
            collect_size_candidates(
                &home.join(rel),
                label,
                min_bytes,
                0,
                &mut scanned_files,
                &mut by_size,
            );
        }

        // Stage 2: Stream-hash ONLY files that share identical byte size
        let mut by_hash: HashMap<(u64, String), Vec<DupCandidate>> = HashMap::new();
        for (size, candidates) in by_size {
            if candidates.len() < 2 {
                continue;
            }
            for (path, label, mtime) in candidates {
                if let Ok(hash) = stream_sha256_file(&path) {
                    by_hash
                        .entry((size, hash))
                        .or_default()
                        .push((path, label, mtime));
                }
            }
        }

        let mut groups = Vec::new();
        let mut total_duplicate_files = 0usize;
        let mut total_reclaimable_bytes = 0u64;

        for ((file_size_bytes, sha256), mut members) in by_hash {
            if members.len() < 2 {
                continue;
            }
            // Keep newest file first (index 0); older copies are reclaimable duplicates
            members.sort_by_key(|m| std::cmp::Reverse(m.2));
            let dup_count = members.len().saturating_sub(1);
            let reclaimable_bytes = file_size_bytes.saturating_mul(dup_count as u64);
            total_duplicate_files += dup_count;
            total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(reclaimable_bytes);

            let files = members
                .into_iter()
                .map(|(path, folder_label, mtime)| {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("文件")
                        .to_string();
                    let modified_at = DateTime::from_timestamp(mtime as i64, 0)
                        .map(|dt| {
                            let local: DateTime<Local> = dt.into();
                            local.format("%Y-%m-%d %H:%M").to_string()
                        })
                        .unwrap_or_else(|| "—".to_string());
                    DuplicateFileMember {
                        name,
                        path: path.to_string_lossy().into_owned(),
                        modified_at,
                        folder_label,
                    }
                })
                .collect();

            groups.push(DuplicateFileGroup {
                sha256,
                file_size_bytes,
                reclaimable_bytes,
                files,
            });
        }

        groups.sort_by_key(|g| std::cmp::Reverse(g.reclaimable_bytes));
        groups.truncate(40);

        Ok(DuplicateScanSnapshot {
            groups,
            total_duplicate_files,
            total_reclaimable_bytes,
            scanned_files,
        })
    }

    pub(super) fn scan_installer_packages_impl(&self) -> GuardResult<Vec<InstallerPackageItem>> {
        let Some(home) = dirs::home_dir() else {
            return Ok(Vec::new());
        };
        let apps = Self::installed_applications();
        let mut installed_pairs: Vec<(String, String)> = Vec::with_capacity(apps.len() * 2);
        for (name, _, app_path) in apps {
            let stem = Path::new(&app_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToString::to_string);
            installed_pairs.push((name.clone(), app_path.clone()));
            if let Some(stem_name) = stem {
                if !stem_name.eq_ignore_ascii_case(&name) {
                    installed_pairs.push((stem_name, app_path));
                }
            }
        }

        let roots = [
            (home.join("Downloads"), "下载"),
            (home.join("Desktop"), "桌面"),
        ];
        let mut items: Vec<InstallerPackageItem> = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();

        for (root, folder_label) in roots {
            if !root.is_dir() {
                continue;
            }
            collect_macos_installers(
                &root,
                folder_label,
                0,
                &home,
                &installed_pairs,
                &mut seen,
                &mut items,
            );
        }

        items.sort_by(|a, b| {
            b.is_installed
                .cmp(&a.is_installed)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        });
        items.truncate(100);
        Ok(items)
    }
}

fn collect_macos_installers(
    dir: &Path,
    folder_label: &str,
    depth: u8,
    home: &Path,
    installed_pairs: &[(String, String)],
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<InstallerPackageItem>,
) {
    if depth > 1 || out.len() >= 200 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || is_protected_path(&path, Some(home)) {
            continue;
        }
        let lower = fname.to_ascii_lowercase();
        let is_pkg_bundle = ft.is_dir() && (lower.ends_with(".pkg") || lower.ends_with(".mpkg"));
        if ft.is_dir() && !is_pkg_bundle {
            collect_macos_installers(
                &path,
                folder_label,
                depth + 1,
                home,
                installed_pairs,
                seen,
                out,
            );
            continue;
        }

        let matched = match_installer_to_installed_app(&fname, installed_pairs);
        let size_bytes = if is_pkg_bundle {
            bounded_dir_size(&path, 0)
        } else {
            entry.metadata().map(|m| m.len()).unwrap_or(0)
        };
        let min_bytes = 256 * 1024;
        if size_bytes < min_bytes {
            continue;
        }
        let kind = match is_installer_filename(&fname, false) {
            Some(label) => label,
            None => {
                if lower.ends_with(".zip") && matched.is_some() && size_bytes >= 5 * 1024 * 1024 {
                    "应用压缩包"
                } else {
                    continue;
                }
            }
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        let modified_at = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .map(|st| {
                let dt: DateTime<Local> = st.into();
                dt.format("%Y-%m-%d %H:%M").to_string()
            })
            .unwrap_or_else(|| "—".to_string());
        let path_str = path.to_string_lossy().into_owned();
        let (is_installed, matched_app_name, matched_app_path) = match matched {
            Some((name, app_path)) => (true, Some(name), Some(app_path)),
            None => (false, None, None),
        };
        out.push(InstallerPackageItem {
            id: path_str.clone(),
            name: fname,
            path: path_str,
            kind: kind.to_string(),
            size_bytes,
            modified_at,
            folder_label: folder_label.to_string(),
            is_installed,
            matched_app_name,
            matched_app_path,
        });
    }
}

pub(super) fn read_app_plist_meta(
    app_bundle: &Path,
) -> (Option<String>, Option<String>, Option<String>) {
    let plist_path = app_bundle.join("Contents/Info.plist");
    let Ok(val) = plist::Value::from_file(&plist_path) else {
        return (None, None, None);
    };
    let Some(dict) = val.as_dictionary() else {
        return (None, None, None);
    };
    let display_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let version = dict
        .get("CFBundleShortVersionString")
        .or_else(|| dict.get("CFBundleVersion"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    (display_name, bundle_id, version)
}

pub(super) fn parse_macos_df(output: &str, mount_point: &str) -> DiskVolumeInfo {
    if let Some(line) = output.lines().nth(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let total_kb = cols[1].parse::<u64>().unwrap_or(0);
            let avail_kb = cols[3].parse::<u64>().unwrap_or(0);
            let total_bytes = total_kb.saturating_mul(1024);
            let available_bytes = avail_kb.saturating_mul(1024);
            let used_bytes = total_bytes.saturating_sub(available_bytes);
            let used_percent = if total_bytes > 0 {
                (used_bytes as f64 / total_bytes as f64 * 100.0) as f32
            } else {
                0.0
            };
            return DiskVolumeInfo {
                mount_point: mount_point.to_string(),
                total_bytes,
                used_bytes,
                available_bytes,
                used_percent,
            };
        }
    }
    DiskVolumeInfo {
        mount_point: mount_point.to_string(),
        total_bytes: 0,
        used_bytes: 0,
        available_bytes: 0,
        used_percent: 0.0,
    }
}

pub(super) fn collect_large_files(
    dir: &Path,
    folder_label: &str,
    min_bytes: u64,
    depth: u8,
    out: &mut Vec<LargeFileItem>,
) {
    if depth > 3 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(400) {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            let sz = meta.len();
            if sz >= min_bytes {
                let modified_at = meta
                    .modified()
                    .ok()
                    .map(|t| {
                        let dt: DateTime<Local> = t.into();
                        dt.format("%Y-%m-%d").to_string()
                    })
                    .unwrap_or_else(|| "—".to_string());
                out.push(LargeFileItem {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    path: path.to_string_lossy().into_owned(),
                    size_bytes: sz,
                    modified_at,
                    folder_label: folder_label.to_string(),
                });
            }
        } else if meta.is_dir() {
            // Skip .app bundles when scanning large files
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                continue;
            }
            collect_large_files(&path, folder_label, min_bytes, depth + 1, out);
        }
    }
}

pub(super) fn resolve_app_bundle_root(raw_path: &str) -> Option<PathBuf> {
    let trimmed = raw_path.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(idx) = trimmed.find(".app/") {
        return Some(PathBuf::from(&trimmed[..idx + 4]));
    }
    if trimmed.ends_with(".app") {
        return Some(PathBuf::from(trimmed));
    }
    None
}

pub(super) fn find_bundle_icon_file(bundle_root: &Path) -> Option<PathBuf> {
    let resources_dir = bundle_root.join("Contents/Resources");
    if !resources_dir.is_dir() {
        return None;
    }

    let info_plist = bundle_root.join("Contents/Info.plist");
    if let Ok(bytes) = fs::read(&info_plist) {
        if let Ok(value) = plist::from_bytes::<plist::Value>(&bytes) {
            if let Some(dict) = value.as_dictionary() {
                for key in ["CFBundleIconFile", "CFBundleIconName"] {
                    if let Some(raw_name) = dict.get(key).and_then(|v| v.as_string()) {
                        let name = raw_name.trim();
                        if name.is_empty() {
                            continue;
                        }
                        let direct = resources_dir.join(name);
                        if direct.is_file() {
                            return Some(direct);
                        }
                        if !name.to_ascii_lowercase().ends_with(".icns") {
                            let with_ext = resources_dir.join(format!("{name}.icns"));
                            if with_ext.is_file() {
                                return Some(with_ext);
                            }
                        }
                    }
                }
            }
        }
    }

    let bundle_stem = bundle_root
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let mut fallback_icns: Option<PathBuf> = None;
    if let Ok(entries) = fs::read_dir(&resources_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("icns"))
                != Some(true)
            {
                continue;
            }
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if stem == "appicon" || stem == "icon" || stem == "app" || stem == bundle_stem {
                return Some(p);
            }
            if fallback_icns.is_none() {
                fallback_icns = Some(p);
            }
        }
    }
    fallback_icns
}

pub(super) fn extract_macos_bundle_icon_data_url(bundle_root: &Path) -> Option<String> {
    let icon_path = find_bundle_icon_file(bundle_root)?;
    let mtime_secs = fs::metadata(&icon_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut hasher = Sha256::new();
    hasher.update(bundle_root.to_string_lossy().as_bytes());
    hasher.update(b":");
    hasher.update(mtime_secs.to_le_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    let cache_key = &hash_hex[..16];

    let cache_dir = dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".markguard")
        .join("icon-cache");
    let _ = fs::create_dir_all(&cache_dir);

    let cached_png = cache_dir.join(format!("{cache_key}.png"));
    if let Ok(bytes) = fs::read(&cached_png) {
        if !bytes.is_empty() {
            return Some(format!("data:image/png;base64,{}", encode_base64(&bytes)));
        }
    }

    let tmp_png = cache_dir.join(format!("{cache_key}.{}.tmp.png", std::process::id()));
    let icon_str = icon_path.to_string_lossy();
    let tmp_str = tmp_png.to_string_lossy();
    let out = crate::platform::run_cmd_timeout(
        "/usr/bin/sips",
        &[
            "-s",
            "format",
            "png",
            "-z",
            "64",
            "64",
            icon_str.as_ref(),
            "--out",
            tmp_str.as_ref(),
        ],
        std::time::Duration::from_secs(5),
    )
    .ok()?;

    if !out.success() {
        let _ = fs::remove_file(&tmp_png);
        return None;
    }

    let bytes = fs::read(&tmp_png).ok()?;
    if bytes.is_empty() {
        let _ = fs::remove_file(&tmp_png);
        return None;
    }
    let _ = fs::rename(&tmp_png, &cached_png);
    Some(format!("data:image/png;base64,{}", encode_base64(&bytes)))
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(super) fn looks_like_third_party_bundle_id(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() >= 3
        && matches!(parts[0], "com" | "org" | "net" | "io" | "app" | "cn")
        && parts[1] != "apple"
}

pub(super) fn bounded_dir_size(path: &Path, depth: u8) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten().take(1500) {
        total = total.saturating_add(bounded_dir_size(&entry.path(), depth + 1));
    }
    total
}

pub(super) fn native_statvfs(path: &str) -> Option<DiskVolumeInfo> {
    let cpath = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    let total_bytes = u64::from(st.f_blocks).saturating_mul(frsize);
    let available_bytes = u64::from(st.f_bavail).saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let used_percent = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64 * 100.0) as f32
    } else {
        0.0
    };
    Some(DiskVolumeInfo {
        mount_point: path.to_string(),
        total_bytes,
        used_bytes,
        available_bytes,
        used_percent,
    })
}

pub(super) fn list_mounted_volumes(internal: &DiskVolumeInfo) -> Vec<MountedVolumeInfo> {
    let mut list = vec![MountedVolumeInfo {
        name: "Macintosh HD（内置磁盘）".to_string(),
        mount_point: internal.mount_point.clone(),
        total_bytes: internal.total_bytes,
        available_bytes: internal.available_bytes,
        used_percent: internal.used_percent,
        is_internal: true,
    }];
    if let Ok(entries) = fs::read_dir("/Volumes") {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if let Some(vol) = native_statvfs(&p.to_string_lossy()) {
                if vol.total_bytes >= 64 * 1024 * 1024 {
                    list.push(MountedVolumeInfo {
                        name: entry.file_name().to_string_lossy().into_owned(),
                        mount_point: vol.mount_point,
                        total_bytes: vol.total_bytes,
                        available_bytes: vol.available_bytes,
                        used_percent: vol.used_percent,
                        is_internal: false,
                    });
                }
            }
        }
    }
    list
}

pub(super) fn collect_dev_artifacts(
    dir: &Path,
    depth: u8,
    now_secs: u64,
    out: &mut Vec<DevArtifactItem>,
) {
    if depth > 4 || out.len() >= 120 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(400) {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && name != ".venv" && name != ".next" && name != ".nuxt" {
            continue;
        }

        let artifact_kind = match name.as_str() {
            "node_modules" => Some("node_modules"),
            "target" if dir.join("Cargo.toml").exists() => Some("Rust target"),
            ".venv" | "venv" => Some("Python venv"),
            ".next" | ".nuxt" | "dist" | "build"
                if dir.join("package.json").exists() || dir.join("pom.xml").exists() =>
            {
                Some("构建产物")
            }
            _ => None,
        };

        if let Some(kind) = artifact_kind {
            let sz = bounded_dir_size(&p, 0);
            if sz >= 5 * 1024 * 1024 {
                let mtime_secs = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(now_secs);
                let idle_days = (now_secs.saturating_sub(mtime_secs) / 86_400) as u32;
                let project_name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("项目")
                    .to_string();
                let path_str = p.to_string_lossy().into_owned();
                out.push(DevArtifactItem {
                    id: path_str.clone(),
                    project_name,
                    kind: kind.to_string(),
                    path: path_str,
                    size_bytes: sz,
                    idle_days,
                });
            }
            // Do not descend into matched artifact directories
            continue;
        }

        if name == "Library" || name == "Applications" {
            continue;
        }
        collect_dev_artifacts(&p, depth + 1, now_secs, out);
    }
}

pub(super) fn collect_size_candidates(
    dir: &Path,
    folder_label: &str,
    min_bytes: u64,
    depth: u8,
    scanned: &mut usize,
    by_size: &mut HashMap<u64, Vec<(PathBuf, String, u64)>>,
) {
    if depth > 4 || *scanned >= 15_000 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(600) {
        if *scanned >= 15_000 {
            return;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "node_modules" || name == "target" {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if !name.ends_with(".app") {
                collect_size_candidates(&p, folder_label, min_bytes, depth + 1, scanned, by_size);
            }
        } else if meta.is_file() {
            *scanned += 1;
            let sz = meta.len();
            if sz >= min_bytes {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                by_size
                    .entry(sz)
                    .or_default()
                    .push((p, folder_label.to_string(), mtime));
            }
        }
    }
}

pub(super) fn stream_sha256_file(path: &Path) -> GuardResult<String> {
    let file = fs::File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(super) fn collect_trash_summary(trash_dir: &Path) -> Option<TrashSummary> {
    if !trash_dir.is_dir() {
        return None;
    }
    let mut size_bytes: u64 = 0;
    let mut item_count: usize = 0;
    let mut file_budget: usize = 1200;

    fn walk_shallow(dir: &Path, depth: u8, bytes: &mut u64, budget: &mut usize) {
        if depth > 3 || *budget == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() {
                *bytes = bytes.saturating_add(meta.len());
            } else if meta.is_dir() && !meta.file_type().is_symlink() {
                walk_shallow(&entry.path(), depth + 1, bytes, budget);
            }
        }
    }

    let entries = fs::read_dir(trash_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == ".DS_Store" {
            continue;
        }
        item_count += 1;
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            size_bytes = size_bytes.saturating_add(meta.len());
        } else if meta.is_dir() && !meta.file_type().is_symlink() {
            walk_shallow(&entry.path(), 1, &mut size_bytes, &mut file_budget);
        }
    }

    Some(TrashSummary {
        size_bytes,
        item_count,
        path: trash_dir.to_string_lossy().into_owned(),
    })
}
