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
            let len = fs::metadata(source)?.len();
            let digest = if len <= MAX_HASH_FILE_BYTES {
                Some(compute_file_sha256(source)?)
            } else {
                None
            };
            (digest, len)
        } else {
            (None, dir_size_bytes(source))
        };

        move_entry_safely(source, &dest)?;

        Ok(QuarantinedArtifact {
            quarantine_path: dest,
            sha256,
            size_bytes,
        })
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
        move_entry_safely(quarantine_path, original_path)?;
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

fn move_entry_safely(src: &Path, dst: &Path) -> GuardResult<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback: copy then remove source
    if src.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src)?;
    } else {
        fs::copy(src, dst)?;
        fs::remove_file(src)?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> GuardResult<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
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
}
