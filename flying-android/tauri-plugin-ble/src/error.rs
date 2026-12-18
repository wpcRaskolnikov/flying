#[cfg(target_os = "android")]
use tauri::plugin::mobile::PluginInvokeError;

#[cfg(desktop)]
use simplersble::ErrorCode;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("BLE operation is not supported")]
    Unsupported,
    #[error("No BLE adapter detected")]
    NoAdapter,
    #[error("Bluetooth is turned off")]
    Disabled,
    #[error("BLE access denied")]
    PermissionDenied,
    #[error("BLE resource is busy")]
    Busy,
    #[error("BLE peripheral not found")]
    PeerNotFound,
    #[error("BLE connection closed")]
    Disconnected,
    #[error("BLE backend: {0}")]
    Platform(String),
    #[cfg(target_os = "android")]
    #[error(transparent)]
    PluginInvoke(PluginInvokeError),
}

#[cfg(target_os = "android")]
impl From<PluginInvokeError> for Error {
    fn from(error: PluginInvokeError) -> Self {
        let PluginInvokeError::InvokeRejected(response) = &error else {
            return Self::PluginInvoke(error);
        };
        match response.code.as_deref() {
            Some("NO_ADAPTER") => Self::NoAdapter,
            Some("UNSUPPORTED") => Self::Unsupported,
            Some("PERMISSION_DENIED") => Self::PermissionDenied,
            Some("BUSY") => Self::Busy,
            Some("PEER_NOT_FOUND") => Self::PeerNotFound,
            Some("DISCONNECTED") => Self::Disconnected,
            Some("PLATFORM") => Self::Platform(response.to_string()),
            _ => Self::PluginInvoke(error),
        }
    }
}

#[cfg(desktop)]
impl From<simplersble::Error> for Error {
    fn from(error: simplersble::Error) -> Self {
        match error.code() {
            ErrorCode::PeripheralNotConnected => Self::Disconnected,
            ErrorCode::GattServiceNotFound
            | ErrorCode::GattCharacteristicNotFound
            | ErrorCode::GattDescriptorNotFound
            | ErrorCode::OperationNotSupported => Self::Unsupported,
            ErrorCode::WinRtAccessDenied => Self::PermissionDenied,
            ErrorCode::AdapterInUse => Self::Busy,
            _ => Self::Platform(error.to_string()),
        }
    }
}
