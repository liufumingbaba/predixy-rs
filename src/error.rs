use thiserror::Error;

/// Unified error type for predixy-rs with clear operational semantics.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("配置错误: {0}")]
    Config(String),

    #[error("协议解析错误: {0}")]
    Protocol(String),

    #[error("鉴权失败: {0}")]
    Auth(String),

    #[error("权限不足: {0}")]
    PermissionDenied(String),

    #[error("无效数据库编号: {0}")]
    InvalidDb(i64),

    #[error("未知命令: {0}")]
    UnknownCommand(String),

    #[error("命令参数错误: {0}")]
    WrongArity(String),

    #[error("没有可用的后端节点: {0}")]
    NoServerAvailable(String),

    #[error("无法获取后端连接: {0}")]
    NoServerConnection(String),

    #[error("后端连接超时: {0}")]
    Timeout(String),

    #[error("后端连接断开: {0}")]
    BackendClosed(String),

    #[error("当前后端池禁止事务操作")]
    ForbidTransaction,

    #[error("跨分片操作不支持: {0}")]
    CrossShardNotSupported(String),

    #[error("后端返回重定向: {kind} slot={slot} addr={addr}")]
    ClusterRedirect {
        kind: String,
        slot: u16,
        addr: String,
    },

    #[error("后端只读错误: {0}")]
    ReadOnly(String),

    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    #[error("内部错误: {0}")]
    Internal(String),
}

impl ProxyError {
    /// Convert internal error to a standard Redis RESP error message (without leading '-' or trailing CRLF).
    pub fn to_redis_error(&self) -> String {
        match self {
            ProxyError::Auth(msg) => {
                if msg.starts_with("NOAUTH") || msg.starts_with("WRONGPASS") || msg.starts_with("ERR") {
                    msg.clone()
                } else {
                    format!("ERR {}", msg)
                }
            }
            ProxyError::PermissionDenied(msg) => format!("ERR auth permission deny: {}", msg),
            ProxyError::InvalidDb(_) => "ERR invalid DB index".to_string(),
            ProxyError::UnknownCommand(cmd) => format!("ERR unknown command '{}'", cmd),
            ProxyError::WrongArity(msg) => format!("ERR {}", msg),
            ProxyError::NoServerAvailable(_) => "ERR no server available".to_string(),
            ProxyError::NoServerConnection(_) => "ERR no server connection available".to_string(),
            ProxyError::Timeout(_) => "ERR server connection timeout".to_string(),
            ProxyError::BackendClosed(_) => "ERR server connection close".to_string(),
            ProxyError::ForbidTransaction => {
                "ERR forbid transaction in current server pool".to_string()
            }
            ProxyError::CrossShardNotSupported(msg) => format!("CROSSSLOT {}", msg),
            ProxyError::ReadOnly(msg) => format!("READONLY {}", msg),
            ProxyError::Protocol(msg) => format!("ERR protocol error: {}", msg),
            other => format!("ERR {}", other),
        }
    }
}
