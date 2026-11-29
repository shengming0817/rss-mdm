//! Standalone DA composition. No MDM application or running device channel is required.
pub mod config;

pub mod host;

pub mod installation;

pub mod maintenance;

#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    #[error("DA HTTP contract: {0:?}")]
    Contract(Vec<String>),
    #[error("DA configuration rejected")]
    Configuration,
    #[error("DA storage or installation unavailable")]
    Storage,
    #[error("DA identity unavailable or rejected")]
    Identity,
    #[error("DA owner admission rejected")]
    Admission,
    #[error("DA admission rejected at {0}")]
    AdmissionAt(&'static str),
    #[error("DA lifecycle did not complete")]
    Lifecycle,
    #[error("报告保留或安全窗口尚未结束")]
    ReportWindow,
    #[error("冷备或受保护 checkpoint 尚未覆盖报告流")]
    ReportCoverage,
    #[error("回收操作坐标或页序冲突")]
    ReportConflict,
    #[error("DA operation result unknown")]
    Unknown,
}
pub type Result<T> = std::result::Result<T, Error>;

pub mod backup;
pub mod reclaim;

pub fn http_contract() -> Result<serde_json::Value> {
    rss_mdm_device_access_http::contract().map_err(Error::Contract)
}
