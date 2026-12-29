use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::time::Duration;

use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use flate2::read::GzDecoder;
use http::{
    header::{CACHE_CONTROL, CONTENT_TYPE},
    Request, Response, StatusCode,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};
use tauri::{AppHandle, WebviewUrl};
use url::Url;

use crate::domain::error::{GuardError, GuardResult};

pub const PROTOCOL_SCHEME: &str = "markguard";
pub const FEED_REPO: &str = "loserkl/MarkGuard";
const LATEST_RELEASE_API_URLS: &[&str] = &[
    "https://api.github.com/repos/loserkl/MarkGuard/releases/latest",
    "https://gitee.com/api/v5/repos/losertangxuesong/mavlt-guard/releases/latest",
];
const MANIFEST_ASSET_NAME: &str = "markguard-update.json";
const HOT_UPDATE_PUBLIC_KEY_HEX: &str =
    "d97f97e5d74abe962ee180eb5e42b8a07d56bfaf0062a39512e8b487603ae0d3";

const APP_CSP: &str =
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'";
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_BUNDLE_DOWNLOAD_BYTES: u64 = 20 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 40 * 1024 * 1024;
const MAX_EXTRACTED_FILES: usize = 500;
const HTTP_TIMEOUT_SECS: u64 = 25;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HotUpdateBundleSpec {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HotUpdateManifest {
    pub schema_version: u32,
    pub version: String,
    pub min_native_version: String,
    pub published_at: Option<String>,
    pub notes: String,
    pub release_url: Option<String>,
    pub bundle: Option<HotUpdateBundleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActiveHotBundle {
    version: String,
    min_native_version: String,
    installed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HotUpdateStatus {
    pub native_version: String,
    pub active_version: String,
    pub using_hot_bundle: bool,
    pub hot_bundle_installed_at: Option<String>,
    pub feed_repo: String,
    pub signing_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HotUpdateCheckResult {
    pub status: String,
    pub current_version: String,
    pub native_version: String,
    pub latest_version: String,
    pub min_native_version: Option<String>,
    pub published_at: Option<String>,
    pub notes: String,
    pub release_url: Option<String>,
    pub bundle_size: Option<u64>,
    pub manifest: Option<HotUpdateManifest>,
}

#[derive(Debug, Deserialize)]
struct RemoteAsset {
    name: Option<String>,
    browser_download_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemoteRelease {
    tag_name: Option<String>,
    html_url: Option<String>,
    assets: Option<Vec<RemoteAsset>>,
}

#[derive(Debug)]
struct ActiveState {
    meta: Option<ActiveHotBundle>,
    dir: Option<PathBuf>,
}

pub struct HotUpdateManager {
    native_version: String,
    bundles_root: PathBuf,
    active_file: PathBuf,
    active: RwLock<ActiveState>,
}

impl HotUpdateManager {
    pub fn initialize() -> Self {
        let native_version = env!("CARGO_PKG_VERSION").to_string();
        let bundles_root = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".markguard")
            .join("web-bundles");
        let active_file = bundles_root.join("active.json");
        let active_state = load_valid_active_state(&native_version, &bundles_root, &active_file);
        Self {
            native_version,
            bundles_root,
            active_file,
            active: RwLock::new(active_state),
        }
    }

    pub fn status(&self) -> HotUpdateStatus {
        let guard = self.active.read().ok();
        let meta = guard.as_ref().and_then(|g| g.meta.as_ref());
        HotUpdateStatus {
            native_version: self.native_version.clone(),
            active_version: meta
                .map(|m| m.version.clone())
                .unwrap_or_else(|| self.native_version.clone()),
            using_hot_bundle: meta.is_some(),
            hot_bundle_installed_at: meta.map(|m| m.installed_at.clone()),
            feed_repo: FEED_REPO.to_string(),
            signing_configured: is_valid_public_key_hex(HOT_UPDATE_PUBLIC_KEY_HEX),
        }
    }

    pub fn active_bundle_dir(&self) -> Option<PathBuf> {
        self.active.read().ok().and_then(|g| g.dir.clone())
    }

    pub async fn check_for_updates(&self) -> GuardResult<HotUpdateCheckResult> {
        let current_status = self.status();
        let client = build_http_client()?;
        let mut last_err: Option<String> = None;

        for api_url in LATEST_RELEASE_API_URLS {
            let resp = match client
                .get(*api_url)
                .header("Accept", "application/vnd.github+json")
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(format!("无法连接更新源，请检查网络: {e}"));
                    continue;
                }
            };

            if resp.status() == StatusCode::NOT_FOUND {
                continue;
            }
            if !resp.status().is_success() {
                last_err = Some(format!("更新服务返回异常状态: {}", resp.status()));
                continue;
            }

            let body = match read_body_limited(resp, MAX_MANIFEST_BYTES as u64).await {
                Ok(b) => b,
                Err(e) => {
                    last_err = Some(e.to_string());
                    continue;
                }
            };
            if body.is_empty() || body.as_slice() == b"null" {
                continue;
            }

            let release: RemoteRelease = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(format!("解析远端发布信息失败: {e}"));
                    continue;
                }
            };
            let release_url = release.html_url.clone();

            let manifest_url = release
                .assets
                .unwrap_or_default()
                .into_iter()
                .find(|a| a.name.as_deref() == Some(MANIFEST_ASSET_NAME))
                .and_then(|a| a.browser_download_url);

            let Some(raw_manifest_url) = manifest_url else {
                let tag = release.tag_name.unwrap_or_default();
                let note = if tag.is_empty() {
                    "当前最新发布未包含热更新清单".to_string()
                } else {
                    format!("最新发布 {tag} 未包含热更新清单，如需升级请前往发布页")
                };
                return Ok(up_to_date_result(&current_status, note, release_url));
            };

            let validated_url = validate_https_update_url(&raw_manifest_url)?;
            let manifest_resp = client
                .get(validated_url)
                .send()
                .await
                .map_err(|e| GuardError::ProbeFailed(format!("下载更新清单失败: {e}")))?;
            if !manifest_resp.status().is_success() {
                last_err = Some(format!("下载更新清单失败: HTTP {}", manifest_resp.status()));
                continue;
            }
            let manifest_bytes =
                read_body_limited(manifest_resp, MAX_MANIFEST_BYTES as u64).await?;
            let manifest: HotUpdateManifest = serde_json::from_slice(&manifest_bytes)
                .map_err(|e| GuardError::ProbeFailed(format!("更新清单格式无效: {e}")))?;

            return evaluate_manifest_update(
                &self.native_version,
                &current_status.active_version,
                manifest,
            );
        }

        if let Some(err) = last_err {
            Err(GuardError::ProbeFailed(err))
        } else {
            Ok(up_to_date_result(
                &current_status,
                "暂无已发布的远端热更新版本".to_string(),
                None,
            ))
        }
    }

    pub async fn apply_hot_update(
        &self,
        manifest: HotUpdateManifest,
    ) -> GuardResult<HotUpdateStatus> {
        let current_status = self.status();
        let eval = evaluate_manifest_update(
            &self.native_version,
            &current_status.active_version,
            manifest.clone(),
        )?;
        if eval.status != "hot_available" {
            return Err(GuardError::InvalidInput(match eval.status.as_str() {
                "full_required" => "该版本需要升级完整安装包，无法仅热更新前端".to_string(),
                _ => "当前已是最新可用版本".to_string(),
            }));
        }

        let bundle = manifest
            .bundle
            .ok_or_else(|| GuardError::InvalidInput("更新清单缺少热更新包信息".to_string()))?;
        if bundle.size == 0 || bundle.size > MAX_BUNDLE_DOWNLOAD_BYTES {
            return Err(GuardError::InvalidInput(
                "热更新包体积超出安全上限".to_string(),
            ));
        }

        let bundle_url = validate_https_update_url(&bundle.url)?;
        let client = build_http_client()?;
        let resp = client
            .get(bundle_url)
            .send()
            .await
            .map_err(|e| GuardError::ProbeFailed(format!("下载热更新包失败: {e}")))?;
        if !resp.status().is_success() {
            return Err(GuardError::ProbeFailed(format!(
                "下载热更新包失败: HTTP {}",
                resp.status()
            )));
        }
        let archive_bytes = read_body_limited(resp, MAX_BUNDLE_DOWNLOAD_BYTES).await?;
        if archive_bytes.len() as u64 != bundle.size {
            return Err(GuardError::InvalidInput(
                "热更新包大小校验不一致，已取消应用".to_string(),
            ));
        }

        let actual_sha256 = sha256_hex(&archive_bytes);
        if !actual_sha256.eq_ignore_ascii_case(bundle.sha256.trim()) {
            return Err(GuardError::InvalidInput(
                "热更新包 SHA-256 校验失败，已拦截应用".to_string(),
            ));
        }

        let payload = canonical_hot_update_payload(
            &manifest.version,
            &manifest.min_native_version,
            &actual_sha256,
            bundle.size,
        );
        verify_ed25519_signature(HOT_UPDATE_PUBLIC_KEY_HEX, &payload, &bundle.signature)?;

        let version_str = manifest.version.clone();
        let min_native_str = manifest.min_native_version.clone();
        let bundles_root = self.bundles_root.clone();
        let active_file = self.active_file.clone();
        let prev_version = current_status
            .using_hot_bundle
            .then_some(current_status.active_version);

        let (installed_meta, target_dir) = tokio::task::spawn_blocking(move || {
            fs::create_dir_all(&bundles_root)?;
            let staging_dir = bundles_root.join(format!(".staging-{version_str}"));
            if staging_dir.exists() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            fs::create_dir_all(&staging_dir)?;

            if let Err(err) = extract_verified_tar_gz(&archive_bytes, &staging_dir) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }

            let target_dir = bundles_root.join(&version_str);
            if target_dir.exists() {
                let _ = fs::remove_dir_all(&target_dir);
            }
            fs::rename(&staging_dir, &target_dir)?;

            let meta = ActiveHotBundle {
                version: version_str.clone(),
                min_native_version: min_native_str,
                installed_at: Utc::now().to_rfc3339(),
            };
            let meta_json = serde_json::to_vec_pretty(&meta)
                .map_err(|e| GuardError::ProbeFailed(format!("序列化热更新元数据失败: {e}")))?;
            let tmp_active = bundles_root.join(".active.json.tmp");
            fs::write(&tmp_active, meta_json)?;
            fs::rename(&tmp_active, &active_file)?;

            prune_old_bundles(&bundles_root, &version_str, prev_version.as_deref());
            Ok((meta, target_dir))
        })
        .await
        .map_err(|e| GuardError::ProbeFailed(format!("解压热更新包任务中断: {e}")))??;

        {
            let mut guard = self
                .active
                .write()
                .map_err(|_| GuardError::LockPoisoned("热更新状态锁已损坏".to_string()))?;
            guard.meta = Some(installed_meta);
            guard.dir = Some(target_dir);
        }
        Ok(self.status())
    }

    pub fn rollback_to_builtin(&self) -> GuardResult<HotUpdateStatus> {
        if self.active_file.exists() {
            fs::remove_file(&self.active_file)?;
        }
        {
            let mut guard = self
                .active
                .write()
                .map_err(|_| GuardError::LockPoisoned("热更新状态锁已损坏".to_string()))?;
            guard.meta = None;
            guard.dir = None;
        }
        Ok(self.status())
    }

    pub fn open_release_page(&self, raw_url: &str) -> GuardResult<()> {
        let parsed = validate_https_update_url(raw_url)?;
        let url_str = parsed.as_str();
        #[cfg(target_os = "macos")]
        {
            let out = crate::platform::run_cmd_timeout(
                "/usr/bin/open",
                &[url_str],
                std::time::Duration::from_secs(5),
            )
            .map_err(|e| GuardError::ProbeFailed(format!("打开浏览器失败: {e}")))?;
            if out.success() {
                Ok(())
            } else {
                Err(GuardError::ProbeFailed("未能打开远端发布页".to_string()))
            }
        }
        #[cfg(target_os = "windows")]
        {
            let out = crate::platform::run_cmd_timeout(
                "rundll32",
                &["url.dll,FileProtocolHandler", url_str],
                std::time::Duration::from_secs(5),
            )
            .map_err(|e| GuardError::ProbeFailed(format!("打开浏览器失败: {e}")))?;
            if out.success() {
                Ok(())
            } else {
                Err(GuardError::ProbeFailed("未能打开远端发布页".to_string()))
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = url_str;
            Err(GuardError::ProbeFailed(
                "当前平台暂不支持自动打开发布页".to_string(),
            ))
        }
    }
}

pub fn app_protocol_url() -> GuardResult<Url> {
    let raw = if cfg!(any(target_os = "windows", target_os = "android")) {
        format!("http://{PROTOCOL_SCHEME}.localhost/index.html")
    } else {
        format!("{PROTOCOL_SCHEME}://localhost/index.html")
    };
    Url::parse(&raw).map_err(|e| GuardError::ProbeFailed(format!("构建应用协议地址失败: {e}")))
}

pub fn webview_protocol_url() -> GuardResult<WebviewUrl> {
    Ok(WebviewUrl::CustomProtocol(app_protocol_url()?))
}

pub fn handle_protocol_request(
    app: &AppHandle,
    manager: &HotUpdateManager,
    request: Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let raw_path = request.uri().path();
    let rel_path = sanitize_protocol_rel_path(raw_path).unwrap_or_else(|| "index.html".to_string());

    if let Some(bundle_dir) = manager.active_bundle_dir() {
        if let Some((bytes, resolved_rel)) = read_hot_bundle_asset(&bundle_dir, &rel_path) {
            return build_asset_response(bytes, &resolved_rel);
        }
    }

    let resolver = app.asset_resolver();
    if let Some(asset) = resolver.get(rel_path.clone()) {
        return build_asset_response(asset.bytes.to_vec(), &rel_path);
    }
    if !rel_path.contains('.') {
        if let Some(asset) = resolver.get("index.html".to_string()) {
            return build_asset_response(asset.bytes.to_vec(), "index.html");
        }
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(b"Not Found".to_vec())
        .unwrap_or_default()
}

fn build_asset_response(bytes: Vec<u8>, rel_path: &str) -> Response<Vec<u8>> {
    let mime = mime_for_path(rel_path);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime)
        .header("Content-Security-Policy", APP_CSP);
    if rel_path == "index.html" {
        builder = builder.header(CACHE_CONTROL, "no-store");
    }
    builder.body(bytes).unwrap_or_default()
}

fn read_hot_bundle_asset(bundle_dir: &Path, rel_path: &str) -> Option<(Vec<u8>, String)> {
    let canon_root = fs::canonicalize(bundle_dir).ok()?;
    let candidate = canon_root.join(rel_path);
    if let Ok(canon_file) = fs::canonicalize(&candidate) {
        if canon_file.starts_with(&canon_root) && canon_file.is_file() {
            let bytes = fs::read(&canon_file).ok()?;
            return Some((bytes, rel_path.to_string()));
        }
    }
    if !rel_path.contains('.') {
        let fallback = canon_root.join("index.html");
        if let Ok(canon_index) = fs::canonicalize(&fallback) {
            if canon_index.starts_with(&canon_root) && canon_index.is_file() {
                let bytes = fs::read(&canon_index).ok()?;
                return Some((bytes, "index.html".to_string()));
            }
        }
    }
    None
}

fn load_valid_active_state(
    native_version: &str,
    bundles_root: &Path,
    active_file: &Path,
) -> ActiveState {
    let Ok(native_sem) = Version::parse(native_version) else {
        return ActiveState {
            meta: None,
            dir: None,
        };
    };
    let Ok(raw) = fs::read(active_file) else {
        return ActiveState {
            meta: None,
            dir: None,
        };
    };
    let Ok(meta) = serde_json::from_slice::<ActiveHotBundle>(&raw) else {
        return ActiveState {
            meta: None,
            dir: None,
        };
    };
    let (Ok(bundle_sem), Ok(min_native_sem)) = (
        Version::parse(&meta.version),
        Version::parse(&meta.min_native_version),
    ) else {
        return ActiveState {
            meta: None,
            dir: None,
        };
    };
    // Auto-bypass stale hot bundles whenever a newer native binary has been installed.
    if bundle_sem <= native_sem || min_native_sem > native_sem {
        let _ = fs::remove_file(active_file);
        return ActiveState {
            meta: None,
            dir: None,
        };
    }
    let dir = bundles_root.join(&meta.version);
    if !dir.join("index.html").is_file() {
        return ActiveState {
            meta: None,
            dir: None,
        };
    }
    ActiveState {
        meta: Some(meta),
        dir: Some(dir),
    }
}

fn prune_old_bundles(bundles_root: &Path, active_ver: &str, prev_ver: Option<&str>) {
    let Ok(entries) = fs::read_dir(bundles_root) else {
        return;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == active_ver || prev_ver == Some(name) {
            continue;
        }
        let _ = fs::remove_dir_all(&path);
    }
}

fn build_http_client() -> GuardResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .user_agent(format!("MarkGuard/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| GuardError::ProbeFailed(format!("初始化 HTTP 客户端失败: {e}")))
}

async fn read_body_limited(mut resp: reqwest::Response, max_bytes: u64) -> GuardResult<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(GuardError::InvalidInput("响应内容超出安全上限".to_string()));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GuardError::ProbeFailed(format!("读取网络响应失败: {e}")))?
    {
        let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(GuardError::InvalidInput("下载内容超出安全上限".to_string()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn up_to_date_result(
    status: &HotUpdateStatus,
    notes: String,
    release_url: Option<String>,
) -> HotUpdateCheckResult {
    HotUpdateCheckResult {
        status: "up_to_date".to_string(),
        current_version: status.active_version.clone(),
        native_version: status.native_version.clone(),
        latest_version: status.active_version.clone(),
        min_native_version: None,
        published_at: None,
        notes,
        release_url,
        bundle_size: None,
        manifest: None,
    }
}

pub fn canonical_hot_update_payload(
    version: &str,
    min_native_version: &str,
    sha256_hex: &str,
    size_bytes: u64,
) -> String {
    format!(
        "markguard-hot-v1\nversion={version}\nmin_native_version={min_native_version}\nsha256={sha256_hex}\nsize={size_bytes}"
    )
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn is_valid_public_key_hex(raw: &str) -> bool {
    let Ok(bytes) = hex::decode(raw.trim()) else {
        return false;
    };
    let Ok(arr): Result<[u8; 32], _> = bytes.try_into() else {
        return false;
    };
    VerifyingKey::from_bytes(&arr).is_ok()
}

pub fn verify_ed25519_signature(
    public_key_hex: &str,
    payload: &str,
    signature_hex: &str,
) -> GuardResult<()> {
    let pk_bytes = hex::decode(public_key_hex.trim())
        .map_err(|_| GuardError::InvalidInput("内置更新公钥格式无效".to_string()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| GuardError::InvalidInput("内置更新公钥长度无效".to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| GuardError::InvalidInput("内置更新公钥解析失败".to_string()))?;

    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|_| GuardError::InvalidInput("更新签名格式无效".to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| GuardError::InvalidInput("更新签名长度无效".to_string()))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(payload.as_bytes(), &signature)
        .map_err(|_| GuardError::InvalidInput("热更新签名校验未通过，已拒绝应用".to_string()))
}

pub fn validate_https_update_url(raw_url: &str) -> GuardResult<Url> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| GuardError::InvalidInput("更新链接格式无效".to_string()))?;
    if parsed.scheme() != "https" {
        return Err(GuardError::InvalidInput(
            "安全限制：仅允许 HTTPS 更新链接".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    let allowed = host == "gitee.com"
        || host.ends_with(".gitee.com")
        || host == "github.com"
        || host.ends_with(".githubusercontent.com");
    if !allowed {
        return Err(GuardError::InvalidInput(format!(
            "安全限制：不支持的更新域名 {host}"
        )));
    }
    Ok(parsed)
}

pub fn evaluate_manifest_update(
    native_ver: &str,
    active_ver: &str,
    manifest: HotUpdateManifest,
) -> GuardResult<HotUpdateCheckResult> {
    if manifest.schema_version != 1 {
        return Err(GuardError::InvalidInput(format!(
            "不支持的更新清单版本: {}",
            manifest.schema_version
        )));
    }
    let native_sem = Version::parse(native_ver)
        .map_err(|_| GuardError::InvalidInput("当前主程序版本号无效".to_string()))?;
    let active_sem = Version::parse(active_ver)
        .map_err(|_| GuardError::InvalidInput("当前运行版本号无效".to_string()))?;
    let latest_sem = Version::parse(manifest.version.trim())
        .map_err(|_| GuardError::InvalidInput("远端版本号无效".to_string()))?;
    let min_native_sem = Version::parse(manifest.min_native_version.trim())
        .map_err(|_| GuardError::InvalidInput("远端最低主程序版本号无效".to_string()))?;

    if latest_sem <= active_sem {
        return Ok(HotUpdateCheckResult {
            status: "up_to_date".to_string(),
            current_version: active_ver.to_string(),
            native_version: native_ver.to_string(),
            latest_version: manifest.version,
            min_native_version: Some(manifest.min_native_version),
            published_at: manifest.published_at,
            notes: manifest.notes,
            release_url: manifest.release_url,
            bundle_size: None,
            manifest: None,
        });
    }

    if min_native_sem > native_sem || manifest.bundle.is_none() {
        return Ok(HotUpdateCheckResult {
            status: "full_required".to_string(),
            current_version: active_ver.to_string(),
            native_version: native_ver.to_string(),
            latest_version: manifest.version,
            min_native_version: Some(manifest.min_native_version),
            published_at: manifest.published_at,
            notes: manifest.notes,
            release_url: manifest.release_url,
            bundle_size: None,
            manifest: None,
        });
    }

    let bundle_size = manifest.bundle.as_ref().map(|b| b.size);
    Ok(HotUpdateCheckResult {
        status: "hot_available".to_string(),
        current_version: active_ver.to_string(),
        native_version: native_ver.to_string(),
        latest_version: manifest.version.clone(),
        min_native_version: Some(manifest.min_native_version.clone()),
        published_at: manifest.published_at.clone(),
        notes: manifest.notes.clone(),
        release_url: manifest.release_url.clone(),
        bundle_size,
        manifest: Some(manifest),
    })
}

pub fn extract_verified_tar_gz(archive_bytes: &[u8], dest_dir: &Path) -> GuardResult<()> {
    let decoder = GzDecoder::new(archive_bytes);
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| GuardError::InvalidInput(format!("无法读取热更新压缩包: {e}")))?;

    let mut total_bytes = 0u64;
    let mut file_count = 0usize;

    for entry_res in entries {
        let entry = entry_res
            .map_err(|e| GuardError::InvalidInput(format!("热更新压缩包条目损坏: {e}")))?;
        let entry_type = entry.header().entry_type();
        if matches!(
            entry_type,
            EntryType::Symlink
                | EntryType::Link
                | EntryType::Char
                | EntryType::Block
                | EntryType::Fifo
        ) {
            return Err(GuardError::UnsafePath(
                "安全拦截：热更新包禁止包含链接或设备文件".to_string(),
            ));
        }

        let rel_path = entry
            .path()
            .map_err(|_| GuardError::UnsafePath("热更新包包含非法路径编码".to_string()))?
            .into_owned();
        if rel_path.is_absolute()
            || rel_path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(GuardError::UnsafePath(
                "安全拦截：热更新包包含越界路径".to_string(),
            ));
        }

        let out_path = dest_dir.join(&rel_path);
        if entry_type == EntryType::Directory {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        if entry_type != EntryType::Regular {
            continue;
        }

        file_count += 1;
        if file_count > MAX_EXTRACTED_FILES {
            return Err(GuardError::InvalidInput(
                "热更新包文件数量超出安全上限".to_string(),
            ));
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut buf = Vec::new();
        let remaining = MAX_EXTRACTED_BYTES.saturating_sub(total_bytes);
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| GuardError::InvalidInput(format!("解压热更新文件失败: {e}")))?;
        total_bytes = total_bytes.saturating_add(buf.len() as u64);
        if total_bytes > MAX_EXTRACTED_BYTES {
            return Err(GuardError::InvalidInput(
                "热更新包解压后体积超出安全上限".to_string(),
            ));
        }
        fs::write(&out_path, buf)?;
    }

    let index_path = dest_dir.join("index.html");
    let index_meta = fs::metadata(&index_path)
        .map_err(|_| GuardError::InvalidInput("热更新包缺少 index.html 入口文件".to_string()))?;
    if !index_meta.is_file() || index_meta.len() == 0 {
        return Err(GuardError::InvalidInput(
            "热更新包 index.html 为空".to_string(),
        ));
    }
    Ok(())
}

pub fn sanitize_protocol_rel_path(uri_path: &str) -> Option<String> {
    let trimmed = uri_path.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Some("index.html".to_string());
    }
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return None;
    }
    let path = Path::new(trimmed);
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                parts.push(s.to_str()?);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        Some("index.html".to_string())
    } else {
        Some(parts.join("/"))
    }
}

pub fn mime_for_path(rel_path: &str) -> &'static str {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use flate2::{write::GzEncoder, Compression};
    use tar::{Builder, Header};

    #[test]
    fn verifies_ed25519_signature_and_rejects_tampering() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let payload = canonical_hot_update_payload("0.1.1", "0.1.0", "abcd", 1234);
        let sig_hex = hex::encode(sk.sign(payload.as_bytes()).to_bytes());

        assert!(verify_ed25519_signature(&pk_hex, &payload, &sig_hex).is_ok());
        assert!(verify_ed25519_signature(&pk_hex, "tampered", &sig_hex).is_err());
        assert!(is_valid_public_key_hex(HOT_UPDATE_PUBLIC_KEY_HEX));
    }

    #[test]
    fn validates_https_allowlist_and_blocks_untrusted_hosts() {
        assert!(validate_https_update_url(
            "https://gitee.com/losertangxuesong/mavlt-guard/releases/download/v0.1.1/a.tar.gz"
        )
        .is_ok());
        assert!(validate_https_update_url(
            "https://objects.githubusercontent.com/a/b/markguard-hot-0.1.1.tar.gz"
        )
        .is_ok());
        assert!(validate_https_update_url("http://gitee.com/a.tar.gz").is_err());
        assert!(validate_https_update_url("https://evil.example.com/a.tar.gz").is_err());
        assert!(validate_https_update_url("https://gitee.com.evil.example/a.tar.gz").is_err());
    }

    #[test]
    fn evaluates_semver_upgrade_downgrade_and_full_required() {
        let bundle = Some(HotUpdateBundleSpec {
            url: "https://gitee.com/losertangxuesong/mavlt-guard/releases/download/v0.2.0/b.tar.gz"
                .into(),
            sha256: "00".into(),
            size: 100,
            signature: "11".into(),
        });

        let same = evaluate_manifest_update(
            "0.1.0",
            "0.1.0",
            HotUpdateManifest {
                schema_version: 1,
                version: "0.1.0".into(),
                min_native_version: "0.1.0".into(),
                published_at: None,
                notes: "".into(),
                release_url: None,
                bundle: bundle.clone(),
            },
        )
        .unwrap();
        assert_eq!(same.status, "up_to_date");

        let downgrade = evaluate_manifest_update(
            "0.1.0",
            "0.1.5",
            HotUpdateManifest {
                schema_version: 1,
                version: "0.1.4".into(),
                min_native_version: "0.1.0".into(),
                published_at: None,
                notes: "".into(),
                release_url: None,
                bundle: bundle.clone(),
            },
        )
        .unwrap();
        assert_eq!(downgrade.status, "up_to_date");

        let hot = evaluate_manifest_update(
            "0.1.0",
            "0.1.0",
            HotUpdateManifest {
                schema_version: 1,
                version: "0.1.1".into(),
                min_native_version: "0.1.0".into(),
                published_at: None,
                notes: "UI polish".into(),
                release_url: None,
                bundle: bundle.clone(),
            },
        )
        .unwrap();
        assert_eq!(hot.status, "hot_available");
        assert!(hot.manifest.is_some());

        let full = evaluate_manifest_update(
            "0.1.0",
            "0.1.0",
            HotUpdateManifest {
                schema_version: 1,
                version: "0.2.0".into(),
                min_native_version: "0.2.0".into(),
                published_at: None,
                notes: "Native change".into(),
                release_url: None,
                bundle,
            },
        )
        .unwrap();
        assert_eq!(full.status, "full_required");
    }

    #[test]
    fn extracts_valid_tar_gz_and_blocks_traversal_or_symlink() {
        let mut gz_buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut gz_buf, Compression::fast());
            let mut tar = Builder::new(enc);
            let html = b"<!doctype html><title>ok</title>";
            let mut hdr = Header::new_ustar();
            hdr.set_size(html.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "index.html", &html[..]).unwrap();
            tar.finish().unwrap();
        }
        let tmp = tempfile::tempdir().unwrap();
        assert!(extract_verified_tar_gz(&gz_buf, tmp.path()).is_ok());
        assert!(tmp.path().join("index.html").is_file());

        let mut sym_gz = Vec::new();
        {
            let enc = GzEncoder::new(&mut sym_gz, Compression::fast());
            let mut tar = Builder::new(enc);
            let mut hdr = Header::new_ustar();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_cksum();
            tar.append_link(&mut hdr, "evil", "/etc/passwd").unwrap();
            tar.finish().unwrap();
        }
        let tmp2 = tempfile::tempdir().unwrap();
        assert!(extract_verified_tar_gz(&sym_gz, tmp2.path()).is_err());

        assert_eq!(sanitize_protocol_rel_path("/"), Some("index.html".into()));
        assert_eq!(
            sanitize_protocol_rel_path("/assets/app.js"),
            Some("assets/app.js".into())
        );
        assert_eq!(sanitize_protocol_rel_path("/../etc/passwd"), None);
        assert_eq!(
            mime_for_path("assets/app.js"),
            "text/javascript; charset=utf-8"
        );
    }

    #[test]
    fn bypasses_stale_hot_bundle_when_native_is_newer() {
        let tmp = tempfile::tempdir().unwrap();
        let active_file = tmp.path().join("active.json");
        let old_dir = tmp.path().join("0.1.1");
        fs::create_dir_all(&old_dir).unwrap();
        fs::write(old_dir.join("index.html"), b"<html></html>").unwrap();
        let meta = ActiveHotBundle {
            version: "0.1.1".into(),
            min_native_version: "0.1.0".into(),
            installed_at: "2026-12-26T00:00:00Z".into(),
        };
        fs::write(&active_file, serde_json::to_vec(&meta).unwrap()).unwrap();

        let state = load_valid_active_state("0.1.2", tmp.path(), &active_file);
        assert!(state.meta.is_none());
        assert!(state.dir.is_none());
        assert!(!active_file.exists());
    }
}
