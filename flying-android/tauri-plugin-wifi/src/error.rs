use std::{io, sync::Arc};
#[cfg(target_os = "android")]
use tauri::plugin::mobile::PluginInvokeError;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("Wi-Fi operation is not supported")]
    Unsupported,
    #[error("No Wi-Fi adapter detected")]
    NoAdapter,
    #[error("Wi-Fi access denied")]
    PermissionDenied,
    #[error("Requested Wi-Fi resource or interface is already in use or cleaning up")]
    Busy,
    #[error("Invalid Wi-Fi options: {0}")]
    Invalid(&'static str),
    #[error("Wi-Fi operation cancelled")]
    Cancelled,
    #[error("Wi-Fi setup timed out")]
    Timeout,
    #[error("Wi-Fi session lost")]
    Lost,
    #[error("No IPv4 gateway on the selected Wi-Fi network")]
    GatewayUnavailable,
    #[error("Wi-Fi backend: {0}")]
    Platform(String),
    #[error(transparent)]
    Io(Arc<io::Error>),
    #[cfg(target_os = "android")]
    #[error(transparent)]
    PluginInvoke(Arc<PluginInvokeError>),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(Arc::new(error))
    }
}

#[cfg(target_os = "android")]
impl From<PluginInvokeError> for Error {
    fn from(error: PluginInvokeError) -> Self {
        let PluginInvokeError::InvokeRejected(response) = &error else {
            return Self::PluginInvoke(Arc::new(error));
        };
        match response.code.as_deref() {
            Some("NO_ADAPTER") => Self::NoAdapter,
            Some("UNSUPPORTED") => Self::Unsupported,
            Some("PERMISSION_DENIED") => Self::PermissionDenied,
            Some("BUSY") => Self::Busy,
            Some("TIMEOUT") => Self::Timeout,
            Some("CANCELLED") => Self::Cancelled,
            Some("LOST") => Self::Lost,
            Some("PLATFORM") => Self::Platform(response.to_string()),
            _ => Self::PluginInvoke(Arc::new(error)),
        }
    }
}
