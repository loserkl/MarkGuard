use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::safety::is_protected_path;

/// Max file size for computing SHA-256 on quarantine (512 MB). Larger archives/DMGs move instantly via rename.
const MAX_HASH_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Reversible quarantine storage (`~/.mavltguard/quarantine/<rollback_id>/`).
/// Guarantees MavltGuard never performs silent destructive `rm -rf`.
pub struct QuarantineVault {
    root_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct QuarantinedArtifact {
    pub quarantine_path: PathBuf,
    pub sha256: Option<String>,
    pub size_bytes: u64,
}

impl QuarantineVault {
    pub fn new(root_dir: PathBuf) -> GuardResult<Self> {
        fs::create_dir_all(&root_dir)?;
        Ok(Self { root_dir })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Moves a file or directory safely into quarantine with optional SHA-256 checksum for files.
    pub fn quarantine_path(
        &self,
        rollback_id: &str,
        source: &Path,
        home_dir: Option<&Path>,
    ) -> GuardResult<QuarantinedArtifact> {
        if is_protected_path(source, home_dir) {
            return Err(GuardError::ProtectedResource(format!(
                "路径受安全规则保护，禁止移入隔离区: {}",
                source.display()
            )));
        }
        if !source.exists() {
            return Err(GuardError::NotFound(format!(
                "目标文件不存在: {}",
                source.display()
            )));
        }
        let file_name = source
            .file_name()
            .ok_or_else(|| GuardError::UnsafePath("无法解析目标文件名".to_string()))?;

        let slot_dir = self.root_dir.join(rollback_id);
        fs::create_dir_all(&slot_dir)?;
        let dest = slot_dir.join(file_name);

        let (sha256, size_bytes) = if source.is_file() {
            let len = match fs::metadata(source) {
                Ok(meta) => meta.len(),
                Err(err) if is_permission_error(&err) => {
                    let _ = fs::remove_dir(&slot_dir);
                    return Err(GuardError::ElevationRequired(format!(
                        "需要系统管理员权限读取 {}",
                        source.display()
                    )));
                }
                Err(err) => {
                    let _ = fs::remove_dir(&slot_dir);
                    return Err(GuardError::Io(err));
                }
            };
            let digest = if len <= MAX_HASH_FILE_BYTES {
                match compute_file_sha256(source) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        let _ = fs::remove_dir(&slot_dir);
                        return Err(err);
                    }
                }
            } else {
                None
            };
            (digest, len)
        } else {
            (None, dir_size_bytes(source))
        };

        if let Err(err) = move_entry_safely(source, &dest) {
            let _ = fs::remove_dir_all(&slot_dir);
            return Err(err);
        }

        Ok(QuarantinedArtifact {
            quarantine_path: dest,
            sha256,
            size_bytes,
        })
    }

    /// Moves one or more admin-owned entries (e.g. App Store `.app` bundles) into quarantine
    /// using a single macOS Touch ID / password elevation prompt.
    pub fn quarantine_paths_elevated(
        &self,
        items: &[(String, PathBuf)],
        home_dir: Option<&Path>,
    ) -> GuardResult<Vec<(String, PathBuf, QuarantinedArtifact)>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut prepared = Vec::with_capacity(items.len());
        for (rollback_id, source) in items {
            if is_protected_path(source, home_dir) {
                return Err(GuardError::ProtectedResource(format!(
                    "路径受安全规则保护，禁止移入隔离区: {}",
                    source.display()
                )));
            }
            if !source.exists() {
                return Err(GuardError::NotFound(format!(
                    "目标文件不存在: {}",
                    source.display()
                )));
            }
            let file_name = source
                .file_name()
                .ok_or_else(|| GuardError::UnsafePath("无法解析目标文件名".to_string()))?;
            let slot_dir = self.root_dir.join(rollback_id);
            let dest = slot_dir.join(file_name);
            prepared.push((rollback_id.clone(), source.clone(), slot_dir, dest));
        }

        #[cfg(target_os = "macos")]
        {
            for (_, _, slot_dir, _) in &prepared {
                fs::create_dir_all(slot_dir)?;
            }
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let shell_cmds: Vec<String> = prepared
                .iter()
                .map(|(_, src, _, dst)| {
                    let s = shell_quote(&src.to_string_lossy());
                    let d = shell_quote(&dst.to_string_lossy());
                    format!("(mv -f {s} {d} && chown -R {uid}:{gid} {d}) || true")
                })
                .collect();
            let combined = shell_cmds.join("; ");
            let as_escaped = applescript_quote(&combined);
            let script = format!("do shell script \"{as_escaped}\" with administrator privileges");

            let output = match std::process::Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .output()
            {
                Ok(out) => out,
                Err(err) => {
                    for (_, _, slot_dir, _) in &prepared {
                        let _ = fs::remove_dir(slot_dir);
                    }
                    return Err(GuardError::Io(err));
                }
            };

            if !output.status.success() {
                for (_, _, slot_dir, _) in &prepared {
                    let _ = fs::remove_dir(slot_dir);
                }
                let stderr = String::from_utf8_lossy(&output.stderr);
                let lower = stderr.to_ascii_lowercase();
                if lower.contains("-128")
                    || lower.contains("user canceled")
                    || lower.contains("canceled")
                {
                    return Err(GuardError::ElevationRequired(
                        "已取消系统管理员授权，未做任何改动".to_string(),
                    ));
                }
                return Err(GuardError::QuarantineFailed(format!(
                    "管理员授权移动失败: {}",
                    stderr.trim()
                )));
            }

            let mut moved = Vec::new();
            for (rollback_id, src, slot_dir, dest) in prepared {
                if dest.exists() {
                    let size_bytes = dir_size_bytes(&dest);
                    moved.push((
                        rollback_id,
                        src,
                        QuarantinedArtifact {
                            quarantine_path: dest,
                            sha256: None,
                            size_bytes,
                        },
                    ));
                } else {
                    let _ = fs::remove_dir(&slot_dir);
                }
            }

            if moved.is_empty() {
                return Err(GuardError::QuarantineFailed(
                    "目标受 macOS 系统保护，请在访达中手动移到废纸篓或在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中授权".to_string(),
                ));
            }
            Ok(moved)
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = prepared;
            Err(GuardError::ElevationRequired(
                "当前操作需要管理员权限".to_string(),
            ))
        }
    }

    /// Unloads a system-level LaunchAgent / LaunchDaemon and moves its plist into quarantine
    /// using a single macOS Touch ID / password authorization prompt.
    pub fn disable_system_startup_elevated(
        &self,
        rollback_id: &str,
        source: &Path,
        is_daemon: bool,
        home_dir: Option<&Path>,
    ) -> GuardResult<QuarantinedArtifact> {
        if is_protected_path(source, home_dir) {
            return Err(GuardError::ProtectedResource(format!(
                "路径受安全规则保护，禁止移入隔离区: {}",
                source.display()
            )));
        }
        if !source.exists() {
            return Err(GuardError::NotFound(format!(
                "目标文件不存在: {}",
                source.display()
            )));
        }
        let file_name = source
            .file_name()
            .ok_or_else(|| GuardError::UnsafePath("无法解析目标文件名".to_string()))?;

        let slot_dir = self.root_dir.join(rollback_id);
        fs::create_dir_all(&slot_dir)?;
        let dest = slot_dir.join(file_name);

        let size_bytes = fs::metadata(source).map(|m| m.len()).unwrap_or(0);
        let sha256 = if source.is_file() && size_bytes <= MAX_HASH_FILE_BYTES {
            compute_file_sha256(source).ok()
        } else {
            None
        };

        #[cfg(target_os = "macos")]
        {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let domain = if is_daemon {
                "system".to_string()
            } else {
                format!("gui/{uid}")
            };
            let s = shell_quote(&source.to_string_lossy());
            let d = shell_quote(&dest.to_string_lossy());
            let shell_cmd = format!(
                "(/bin/launchctl bootout {domain} {s} 2>/dev/null || true) && mv -f {s} {d} && chown {uid}:{gid} {d}"
            );
            if let Err(err) = run_macos_elevated_shell(
                &shell_cmd,
                "已取消系统管理员授权，未做任何改动",
                "管理员授权停用启动项失败",
            ) {
                let _ = fs::remove_dir(&slot_dir);
                return Err(err);
            }
            if !dest.exists() {
                let _ = fs::remove_dir(&slot_dir);
                return Err(GuardError::QuarantineFailed(
                    "启动项未能移入隔离箱，可能受系统保护限制".to_string(),
                ));
            }
            Ok(QuarantinedArtifact {
                quarantine_path: dest,
                sha256,
                size_bytes,
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (is_daemon, dest, sha256, size_bytes);
            let _ = fs::remove_dir(&slot_dir);
            Err(GuardError::ElevationRequired(
                "当前操作需要管理员权限".to_string(),
            ))
        }
    }

    /// Restores a quarantined system-level LaunchAgent / LaunchDaemon plist with a single
    /// macOS Touch ID / password authorization prompt and reloads it into launchd.
    pub fn restore_system_startup_elevated(
        &self,
        quarantine_path: &Path,
        original_path: &Path,
        is_daemon: bool,
    ) -> GuardResult<()> {
        if !quarantine_path.starts_with(&self.root_dir) {
            return Err(GuardError::UnsafePath(
                "隔离路径不在 MavltGuard 隔离目录范围内".to_string(),
            ));
        }
        if !quarantine_path.exists() {
            return Err(GuardError::NotFound(format!(
                "隔离区文件已不存在: {}",
                quarantine_path.display()
            )));
        }
        if original_path.exists() {
            return Err(GuardError::QuarantineFailed(format!(
                "原路径已存在同名文件，为避免覆盖已中止还原: {}",
                original_path.display()
            )));
        }

        #[cfg(target_os = "macos")]
        {
            let uid = unsafe { libc::getuid() };
            let domain = if is_daemon {
                "system".to_string()
            } else {
                format!("gui/{uid}")
            };
            let q = shell_quote(&quarantine_path.to_string_lossy());
            let orig = shell_quote(&original_path.to_string_lossy());
            let shell_cmd = format!(
                "mv -f {q} {orig} && chown root:wheel {orig} && chmod 644 {orig} && (/bin/launchctl bootstrap {domain} {orig} 2>/dev/null || true)"
            );
            run_macos_elevated_shell(
                &shell_cmd,
                "已取消系统管理员授权，未还原启动项",
                "管理员授权还原启动项失败",
            )?;
            if !original_path.exists() {
                return Err(GuardError::QuarantineFailed(
                    "启动项未能还原到原路径，请检查目录权限".to_string(),
                ));
            }
            if let Some(slot_dir) = quarantine_path.parent() {
                if slot_dir.starts_with(&self.root_dir) && slot_dir != self.root_dir {
                    let _ = fs::remove_dir(slot_dir);
                }
            }
            Ok(())
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = is_daemon;
            Err(GuardError::ElevationRequired(
                "当前操作需要管理员权限".to_string(),
            ))
        }
    }

    /// Restores a quarantined file or directory back to its exact original location.
    pub fn restore_path(
        &self,
        quarantine_path: &Path,
        original_path: &Path,
        expected_sha256: Option<&str>,
    ) -> GuardResult<()> {
        if !quarantine_path.starts_with(&self.root_dir) {
            return Err(GuardError::UnsafePath(
                "隔离路径不在 MavltGuard 隔离目录范围内".to_string(),
            ));
        }
        if !quarantine_path.exists() {
            return Err(GuardError::NotFound(format!(
                "隔离区文件已不存在: {}",
                quarantine_path.display()
            )));
        }
        if original_path.exists() {
            return Err(GuardError::QuarantineFailed(format!(
                "原路径已存在同名文件，为避免覆盖已中止还原: {}",
                original_path.display()
            )));
        }
        if let Some(expected) = expected_sha256 {
            if quarantine_path.is_file() {
                let actual = compute_file_sha256(quarantine_path)?;
                if actual != expected {
                    return Err(GuardError::QuarantineFailed(
                        "隔离文件 SHA-256 校验不一致，已中止还原".to_string(),
                    ));
                }
            }
        }
        if let Some(parent) = original_path.parent() {
            fs::create_dir_all(parent)?;
        }
        match move_entry_safely(quarantine_path, original_path) {
            Ok(()) => {}
            Err(GuardError::ElevationRequired(_)) => {
                restore_entry_elevated(quarantine_path, original_path)?;
            }
            Err(err) => return Err(err),
        }
        if let Some(slot_dir) = quarantine_path.parent() {
            if slot_dir.starts_with(&self.root_dir) && slot_dir != self.root_dir {
                let _ = fs::remove_dir(slot_dir);
            }
        }
        Ok(())
    }

    /// Permanently deletes a single quarantined item when explicitly requested by user from Audit view.
    pub fn purge_quarantined(&self, quarantine_path: &Path) -> GuardResult<()> {
        if !quarantine_path.starts_with(&self.root_dir) {
            return Err(GuardError::UnsafePath(
                "拒绝删除非隔离区目录内路径".to_string(),
            ));
        }
        if quarantine_path.is_dir() {
            fs::remove_dir_all(quarantine_path)?;
        } else if quarantine_path.exists() {
            fs::remove_file(quarantine_path)?;
        }
        if let Some(slot_dir) = quarantine_path.parent() {
            if slot_dir.starts_with(&self.root_dir) && slot_dir != self.root_dir {
                let _ = fs::remove_dir(slot_dir);
            }
        }
        Ok(())
    }

    pub fn stats(&self) -> (usize, u64) {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return (0, 0);
        };
        let mut count = 0usize;
        let mut size = 0u64;
        for entry in entries.flatten() {
            count += 1;
            size = size.saturating_add(dir_size_bytes(&entry.path()));
        }
        (count, size)
    }
}

fn compute_file_sha256(path: &Path) -> GuardResult<String> {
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

fn is_permission_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(1 | 13))
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(18)
}

pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(crate) fn applescript_quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Returns true when moving `path` is likely to require macOS administrator elevation.
pub fn path_likely_requires_elevation(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::getuid() };
        if let Ok(meta) = fs::metadata(path) {
            if meta.uid() != uid {
                return true;
            }
        }
        if let Some(parent) = path.parent() {
            if let Ok(pmeta) = fs::metadata(parent) {
                if pmeta.uid() != uid && (pmeta.mode() & 0o002) == 0 {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn run_macos_elevated_shell(
    shell_cmd: &str,
    cancel_msg: &str,
    fail_prefix: &str,
) -> GuardResult<()> {
    let as_escaped = applescript_quote(shell_cmd);
    let script = format!("do shell script \"{as_escaped}\" with administrator privileges");
    let output = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("-128") || lower.contains("user canceled") || lower.contains("canceled") {
            return Err(GuardError::ElevationRequired(cancel_msg.to_string()));
        }
        return Err(GuardError::QuarantineFailed(format!(
            "{fail_prefix}: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn run_macos_elevated_shell(
    _shell_cmd: &str,
    cancel_msg: &str,
    _fail_prefix: &str,
) -> GuardResult<()> {
    Err(GuardError::ElevationRequired(cancel_msg.to_string()))
}

#[cfg(target_os = "macos")]
fn restore_entry_elevated(quarantine_path: &Path, original_path: &Path) -> GuardResult<()> {
    let q = shell_quote(&quarantine_path.to_string_lossy());
    let orig = shell_quote(&original_path.to_string_lossy());
    run_macos_elevated_shell(
        &format!("mv -f {q} {orig}"),
        "已取消系统管理员授权，未做任何改动",
        "管理员授权还原失败",
    )?;
    if !original_path.exists() {
        return Err(GuardError::QuarantineFailed(
            "目标未能还原到原路径，请检查目录权限".to_string(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn restore_entry_elevated(_quarantine_path: &Path, _original_path: &Path) -> GuardResult<()> {
    Err(GuardError::ElevationRequired(
        "当前操作需要管理员权限".to_string(),
    ))
}

fn move_entry_safely(src: &Path, dst: &Path) -> GuardResult<()> {
    match fs::rename(src, dst) {
        Ok(()) => return Ok(()),
        Err(err) if is_permission_error(&err) => {
            return Err(GuardError::ElevationRequired(format!(
                "需要系统管理员权限移动 {}",
                src.display()
            )));
        }
        Err(err) if !is_cross_device_error(&err) => {
            return Err(GuardError::Io(err));
        }
        Err(_) => {}
    }

    // Cross-volume (EXDEV) fallback: copy then remove source; clean up dst if removal fails
    if src.is_dir() {
        if let Err(err) = copy_dir_recursive(src, dst) {
            let _ = fs::remove_dir_all(dst);
            return Err(err);
        }
        if let Err(err) = fs::remove_dir_all(src) {
            let _ = fs::remove_dir_all(dst);
            if is_permission_error(&err) {
                return Err(GuardError::ElevationRequired(format!(
                    "需要系统管理员权限移动 {}",
                    src.display()
                )));
            }
            return Err(GuardError::Io(err));
        }
    } else {
        if let Err(err) = fs::copy(src, dst) {
            let _ = fs::remove_file(dst);
            return Err(GuardError::Io(err));
        }
        if let Err(err) = fs::remove_file(src) {
            let _ = fs::remove_file(dst);
            if is_permission_error(&err) {
                return Err(GuardError::ElevationRequired(format!(
                    "需要系统管理员权限移动 {}",
                    src.display()
                )));
            }
            return Err(GuardError::Io(err));
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> GuardResult<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_symlink() {
            #[cfg(unix)]
            {
                let link_target = fs::read_link(entry.path())?;
                std::os::unix::fs::symlink(link_target, &target)?;
            }
            continue;
        }
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn dir_size_bytes(path: &Path) -> u64 {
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
    for entry in entries.flatten() {
        total = total.saturating_add(dir_size_bytes(&entry.path()));
    }
    total
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn quarantines_and_restores_file_with_sha256_integrity() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let target_dir = home.join("Library/Caches/com.example.stale");
        fs::create_dir_all(&target_dir).unwrap();
        let file_path = target_dir.join("cache.dat");
        fs::write(&file_path, b"hello mavltguard").unwrap();

        let vault = QuarantineVault::new(tmp.path().join("quarantine")).unwrap();
        let art = vault
            .quarantine_path("rb-001", &file_path, Some(&home))
            .unwrap();
        assert!(!file_path.exists());
        assert!(art.quarantine_path.exists());
        assert!(art.sha256.is_some());

        vault
            .restore_path(&art.quarantine_path, &file_path, art.sha256.as_deref())
            .unwrap();
        assert!(file_path.exists());
        assert_eq!(fs::read(&file_path).unwrap(), b"hello mavltguard");
    }

    #[test]
    fn shell_quote_handles_spaces_unicode_and_single_quotes() {
        assert_eq!(
            shell_quote("/Applications/优酷.app"),
            "'/Applications/优酷.app'"
        );
        assert_eq!(
            shell_quote("/Applications/O'Reilly Reader.app"),
            "'/Applications/O'\\''Reilly Reader.app'"
        );
        assert_eq!(
            applescript_quote("mv -f 'a' \"b\\c\""),
            "mv -f 'a' \\\"b\\\\c\\\""
        );
    }

    #[test]
    fn failed_quarantine_leaves_no_empty_slot_directory() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let missing = home.join("Library/Caches/does-not-exist");
        let vault = QuarantineVault::new(tmp.path().join("quarantine")).unwrap();

        let err = vault.quarantine_path("rb-missing", &missing, Some(&home));
        assert!(err.is_err());
        assert!(!vault.root_dir().join("rb-missing").exists());
    }

    #[test]
    fn user_owned_temp_path_does_not_require_elevation() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("sample.dat");
        fs::write(&file, b"ok").unwrap();
        assert!(!path_likely_requires_elevation(&file));
    }
}
