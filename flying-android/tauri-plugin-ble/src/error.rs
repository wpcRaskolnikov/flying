pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("BLE backend: {0}")]
    Backend(String),
    #[error("unsupported BLE capability or GATT profile")]
    Unsupported,
    #[error("peripheral not found in the scan cache")]
    PeerNotFound,
    #[error("BLE connection closed or unknown")]
    Disconnected,
    #[error("BLE resource already in use")]
    Busy,
    #[error("unknown, expired or already answered BLE request")]
    InvalidRequest,
    #[error("invalid BLE options: {0}")]
    InvalidOptions(&'static str),
    #[error("invalid BLE frame: {0}")]
    Protocol(&'static str),
    #[error("BLE session replaced by a newer session")]
    Superseded,
    #[error("BLE plugin shut down")]
    Closed,
}
