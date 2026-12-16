use std::{io, sync::Arc};

#[cfg(target_os = "android")]
use tauri::plugin::mobile::PluginInvokeError;

#[cfg(target_os = "linux")]
use nmrs::{ConnectionError, raw::zbus};

#[cfg(target_os = "macos")]
use objc2::rc::Retained;
#[cfg(target_os = "macos")]
use objc2_core_wlan::{CWErr, CWErrorDomain};
#[cfg(target_os = "macos")]
use objc2_foundation::{NSError, NSPOSIXErrorDomain};

#[cfg(target_os = "windows")]
use windows::{
    Win32::Foundation::{
        E_ACCESSDENIED, E_NOTIMPL, ERROR_BUSY, ERROR_NOT_SUPPORTED, ERROR_TIMEOUT,
    },
    core::HRESULT,
};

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
    #[error("Wi-Fi resource is busy")]
    Busy,
    #[error("Invalid Wi-Fi options: {0}")]
    Invalid(&'static str),
    #[error("Wi-Fi operation cancelled")]
    Cancelled,
    #[error("Wi-Fi operation timed out")]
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

#[cfg(target_os = "linux")]
impl From<zbus::Error> for Error {
    fn from(error: zbus::Error) -> Self {
        match &error {
            zbus::Error::MethodError(name, _, _)
                if matches!(
                    name.as_str().rsplit('.').next(),
                    Some("PermissionDenied" | "AccessDenied" | "NotAuthorized")
                ) =>
            {
                Self::PermissionDenied
            }
            zbus::Error::FDO(err)
                if matches!(
                    **err,
                    zbus::fdo::Error::AccessDenied(_)
                        | zbus::fdo::Error::InteractiveAuthorizationRequired(_)
                ) =>
            {
                Self::PermissionDenied
            }
            zbus::Error::InputOutput(err) | zbus::Error::Connection(err, _)
                if err.kind() == io::ErrorKind::PermissionDenied =>
            {
                Self::PermissionDenied
            }
            _ => Self::Platform(error.to_string()),
        }
    }
}

#[cfg(target_os = "linux")]
impl From<ConnectionError> for Error {
    fn from(error: ConnectionError) -> Self {
        match error {
            ConnectionError::Dbus(source) => source.into(),
            ConnectionError::DbusOperation { context, source } => match Self::from(source) {
                Self::Platform(message) => Self::Platform(format!("{context}: {message}")),
                error => error,
            },
            ConnectionError::NoWifiDevice => Self::NoAdapter,
            ConnectionError::Timeout | ConnectionError::SupplicantTimeout => Self::Timeout,
            _ => Self::Platform(error.to_string()),
        }
    }
}

#[cfg(target_os = "macos")]
impl From<Retained<NSError>> for Error {
    fn from(error: Retained<NSError>) -> Self {
        let domain = error.domain();
        let code = error.code();
        if &*domain == unsafe { CWErrorDomain } {
            match CWErr(code) {
                CWErr::CWOperationNotPermittedErr => return Self::PermissionDenied,
                CWErr::CWNotSupportedErr => return Self::Unsupported,
                CWErr::CWTimeoutErr | CWErr::CWSupplicantTimeoutErr => return Self::Timeout,
                _ => {}
            }
        } else if &*domain == unsafe { NSPOSIXErrorDomain } {
            match i32::try_from(code) {
                Ok(libc::EPERM | libc::EACCES) => return Self::PermissionDenied,
                Ok(libc::EBUSY) => return Self::Busy,
                Ok(libc::ENOTSUP | libc::EOPNOTSUPP) => return Self::Unsupported,
                Ok(libc::ETIMEDOUT) => return Self::Timeout,
                _ => {}
            }
        }
        Self::Platform(format!("CoreWLAN: {domain} ({code}): {error}"))
    }
}

#[cfg(target_os = "windows")]
impl From<windows::core::Error> for Error {
    fn from(error: windows::core::Error) -> Self {
        const BUSY: HRESULT = HRESULT::from_win32(ERROR_BUSY.0);
        const NOT_SUPPORTED: HRESULT = HRESULT::from_win32(ERROR_NOT_SUPPORTED.0);
        const TIMEOUT: HRESULT = HRESULT::from_win32(ERROR_TIMEOUT.0);

        match error.code() {
            E_ACCESSDENIED => Self::PermissionDenied,
            BUSY => Self::Busy,
            E_NOTIMPL | NOT_SUPPORTED => Self::Unsupported,
            TIMEOUT => Self::Timeout,
            _ => Self::Platform(error.to_string()),
        }
    }
}
