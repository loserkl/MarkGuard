use serde::Serialize;
use thiserror::Error;

/// Unified domain & runtime error for MavltGuard.
/// Never panics across IPC boundaries; always serializes to structured JSON.
#[derive(Debug, Error)]
pub enum GuardError {
    #[error("受安全规则保护，禁止操作: {0}")]
    ProtectedResource(String),

    #[error("参数校验失败: {0}")]
    InvalidInput(String),

    #[error("路径越界或不安全: {0}")]
    UnsafePath(String),

    #[error("需要系统管理员权限: {0}")]
    ElevationRequired(String),

    #[error("未找到目标记录: {0}")]
    NotFound(String),

    #[error("系统探针执行失败: {0}")]
    ProbeFailed(String),

    #[error("隔离或回滚失败: {0}")]
    QuarantineFailed(String),

    #[error("数据库操作失败: {0}")]
    Storage(String),

    #[error("内部锁状态异常: {0}")]
    LockPoisoned(String),

    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for GuardError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcErrorPayload {
    pub code: &'static str,
    pub message: String,
}

impl From<GuardError> for IpcErrorPayload {
    fn from(err: GuardError) -> Self {
        let code = match &err {
            GuardError::ProtectedResource(_) => "PROTECTED_RESOURCE",
            GuardError::InvalidInput(_) => "INVALID_INPUT",
            GuardError::UnsafePath(_) => "UNSAFE_PATH",
            GuardError::ElevationRequired(_) => "ELEVATION_REQUIRED",
            GuardError::NotFound(_) => "NOT_FOUND",
            GuardError::ProbeFailed(_) => "PROBE_FAILED",
            GuardError::QuarantineFailed(_) => "QUARANTINE_FAILED",
            GuardError::Storage(_) => "STORAGE_ERROR",
            GuardError::LockPoisoned(_) => "LOCK_POISONED",
            GuardError::Io(_) => "IO_ERROR",
        };
        Self {
            code,
            message: err.to_string(),
        }
    }
}

pub type GuardResult<T> = Result<T, GuardError>;
