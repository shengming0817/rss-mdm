//! Authorized product runtime projection; App supplies the actual component owners.
//! ref: axum axum/src/middleware/from_fn.rs@axum-v0.8.9 (request extensions).
use crate::{Error, authorization::context::RequestAuth};
use axum::{Extension, Json, extract::State};
use futures::future::BoxFuture;
use rss_mdm_audit_integration::RequestAudit;
use rss_mdm_authorization_service::credential::RequestCredential;
use rss_mdm_http_contract::{Operation as RouteOperation, catalog as contracts};
use rss_mdm_http_contract::{Router, routing::get};
use serde::Serialize;
use std::sync::Arc;

/// The host must recheck its exact tenant/instance binding before observing components.
pub trait Source: Send + Sync {
    fn snapshot<'a>(
        &'a self,
        auth: &'a RequestAuth,
        audit: &'a RequestAudit,
        continuation: &'a RequestCredential,
    ) -> BoxFuture<'a, Result<Snapshot, Error>>;
}
#[derive(schemars::JsonSchema, Serialize)]
pub struct Snapshot {
    pub alive: bool,
    pub ready: bool,
    pub components: Vec<Component>,
    pub channels: Vec<ChannelStatus>,
    #[serde(rename = "firstUse", skip_serializing_if = "Option::is_none")]
    pub first_use: Option<FirstUse>,
}
#[derive(schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelName {
    Windows,
    Apple,
    Agent,
    WindowsPush,
    AgentBootstrap,
    Signing,
}
#[derive(schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelState {
    Disabled,
    Waiting,
    Ready,
    Degraded,
}
#[derive(schemars::JsonSchema, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelStatus {
    pub name: ChannelName,
    pub state: ChannelState,
    pub reasons: Vec<Reason>,
    pub mounted: bool,
    pub loaded_materials: std::collections::BTreeMap<String, i64>,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    pub name: ComponentName,
    pub mounted: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub phases: Vec<PhaseObservation>,
    pub readiness: Readiness,
    /// Current diagnostic observation, independent of the public readiness predicate.
    pub health: Health,
    pub reasons: Vec<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<Task>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<Dependency>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub queues: Vec<Queue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<Runner>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch: Option<Dispatch>,
}
#[derive(schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentName {
    Baseline,
    Telemetry,
    Inventory,
    Policy,
    Group,
    Scope,
    AssetQuery,
    Compliance,
    DeviceAssociations,
    ScopeGroupDelivery,
    AssetInputDelivery,
    DeviceControl,
    SoftwareDeployment,
    NativeInstallation,
    ScriptExecution,
    CollectionExecution,
    EnrollmentTasks,
    DeviceAccessExecution,
    NativeRecoveryCredentials,
    MdmCredentialTasks,
    DaCredentialTasks,
}
#[derive(schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    NotReady,
    NotApplicable,
}
#[derive(schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Healthy,
    Degraded,
    Unknown,
    NotApplicable,
}
#[derive(schemars::JsonSchema, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Task {
    Unknown,
    Pending,
    Running,
    Cancelled,
    Completed,
    Failed,
}
#[derive(schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    MaterialNotSelected,
    MaterialUnreadable,
    MaterialInvalid,
    TrustConflict,
    MaterialRevoked,
    MaterialVersionMismatch,
    IngressUnavailable,
    InitializationAuthorization,
    InitializationContent,
    InitializationConflict,
    InitializationTelemetryBackend,
    Initializing,
    Stopping,
    WorkerNotRunning,
    DeliveryRetrying,
    DependencyUnavailable,
    Deadline,
    SettlementUnknown,
    CommitUnknown,
    RollbackFailed,
    AutomationSuspended,
    PushUnavailable,
    CertificateExpired,
    ClockUnavailable,
    Unobserved,
    ProjectionFailed,
    HistoryExpired,
    OwnershipLost,
    WorkRejected,
    ObservationLimit,
}
#[derive(schemars::JsonSchema, Serialize)]
pub struct Dependency {
    pub name: DependencyName,
    pub state: DependencyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
}
#[derive(schemars::JsonSchema, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyName {
    TelemetryStorage,
    InventoryDelivery,
    ObservationJournal,
    CommandStorage,
    BusinessQueues,
}
#[derive(schemars::JsonSchema, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyState {
    Available,
    Unavailable,
}
#[derive(schemars::JsonSchema, Serialize)]
pub struct Queue {
    pub name: QueueName,
    /// None means the query did not succeed; it is never a zero backlog assertion.
    pub count: Option<u64>,
    pub truncated: Option<bool>,
}
#[derive(schemars::JsonSchema, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueName {
    InitializationAssetsPending,
    InitializationTelemetryPending,
    DeliveryUnknown,
    DeliveryBlocked,
    MaintenancePending,
    DeliveryPending,
    Pending,
    Running,
    Completed,
    Failed,
    Superseded,
    ExecutionInputsPending,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub state: ProgressState,
    pub confirmed_position: Option<u64>,
    pub source_head: Option<u64>,
    pub expired_through: Option<u64>,
    pub failure_position: Option<u64>,
    /// This is a coordinate comparison, not an event count or an atomic snapshot.
    pub lagging: Option<bool>,
    pub invocation_age_ms: Option<u64>,
    pub completed_pass_age_ms: Option<u64>,
    pub source_observation_age_ms: Option<u64>,
    pub applied: Option<u64>,
}
#[derive(schemars::JsonSchema, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressState {
    Unobserved,
    Pending,
    Running,
    CaughtUp,
    HistoryExpired,
    Limited,
    Failed,
    Unavailable,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunResult {
    pub successful: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    pub observed_at: Option<i64>,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Runner {
    pub scan: Option<RunResult>,
    pub unresolved_attempts: u64,
    pub truncated: bool,
    pub latest_failure: Option<AttemptFailure>,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttemptFailure {
    pub stage: AttemptStage,
    pub reason: Reason,
    pub observed_at: Option<i64>,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStage {
    Observe,
    Apply,
    Renew,
    Finish,
}

pub fn routes() -> Router<Arc<dyn Source>, impl rss_mdm_http_contract::module::Declaration + use<>>
{
    {
        rss_mdm_http_contract::route_module! { struct RoutesModule1 for [Browser] { get_read } }
        RoutesModule1 {
            get_read: rss_mdm_http_contract::module::Route::new(
                "/runtime/diagnostics",
                get(read, &contracts::DIAGNOSTICS, &[RouteOperation::Get]),
            ),
        }
        .assemble()
    }
}
async fn read(
    axum::extract::Path(_tenant): axum::extract::Path<uuid::Uuid>,

    State(source): State<Arc<dyn Source>>,
    Extension(auth): Extension<RequestAuth>,
    Extension(audit): Extension<RequestAudit>,
    Extension(continuation): Extension<crate::http_operation::RequestContinuation>,
) -> Result<Json<Snapshot>, Error> {
    audit.set_action(
        "runtime_diagnostics_read",
        rss_mdm_audit_integration::AuditIntent::Routine,
    );
    audit.target("runtime");
    auth.proof
        .manage(rss_mdm_authorization_service::Permission::RuntimeDiagnosticsRead)?;
    source
        .snapshot(&auth, &audit, continuation.secret())
        .await
        .map(Json)
}

#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dispatch {
    pub event_after: u64,
    pub window_open: bool,
}

#[derive(schemars::JsonSchema, Serialize)]
pub struct PhaseObservation {
    pub name: PhaseName,
    pub state: PhaseState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseName {
    Recovery,
    Relay,
    Inputs,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseState {
    Unobserved,
    Healthy,
    Failed,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "snake_case", tag = "access", content = "summary")]
pub enum FirstUse {
    Available(FirstUseSummary),
    Forbidden,
    Unavailable,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirstUseSummary {
    pub revision: i64,
    pub can_complete: bool,
    pub complete: bool,
    pub steps: Vec<FirstUseStep>,
}
#[derive(schemars::JsonSchema, Serialize)]
pub struct FirstUseStep {
    pub id: String,
    pub status: FirstUseStatus,
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirstUseStatus {
    Ready,
    Unconfigured,
    Pending,
    Unknown,
    Unavailable,
    Forbidden,
    Skipped,
}
