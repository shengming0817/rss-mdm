//! Scan only committed heads. Rotation and retry times are disposable process state.
use super::*;
use crate::collection::store::{DeliveryError, DeliveryHead};
use sha2::Digest as _;
use std::collections::BTreeMap;
use uuid::Uuid;

pub(super) const IDLE: Duration = Duration::from_secs(5);
const CONTENTION: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(super) struct Scan {
    after: String,
    progressed: bool,
    expiry_retry: Option<(Instant, bool)>,
    blocked: BTreeMap<Uuid, Pause>,
}
struct Pause {
    until: Instant,
    failed: bool,
    seen: bool,
}
#[derive(Debug, Clone, Copy)]
enum Attempt {
    Acknowledged,
    Busy,
    Deferred,
    Unknown,
    Failed(WorkerFailure),
}
impl Attempt {
    fn storage(error: DeliveryError, phase: WorkerFailure) -> Self {
        match error {
            DeliveryError::CommitUnknown => {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"mdm_inventory_ack_deferred","phase":phase,"commitUnknown":true})
                );
                Self::Unknown
            }
            DeliveryError::Temporary => Self::Deferred,
            DeliveryError::Permanent(_) => Self::Failed(phase),
        }
    }
}

impl Scan {
    pub(super) fn is_idle(&self) -> bool {
        self.after.is_empty()
            && self.blocked.is_empty()
            && self.expiry_retry.is_none()
            && !self.progressed
    }
    pub(super) fn failed(&self) -> bool {
        self.expiry_retry.is_some_and(|(_, failed)| failed)
            || self.blocked.values().any(|pause| pause.failed)
    }
    fn end_sweep(&mut self) -> bool {
        self.after.clear();
        self.blocked
            .retain(|_, pause| std::mem::take(&mut pause.seen));
        std::mem::take(&mut self.progressed)
    }
    fn next_retry(&self, now: Instant) -> Instant {
        self.blocked
            .values()
            .map(|pause| pause.until)
            .min()
            .unwrap_or(now + IDLE)
    }
}

pub(super) struct Pass {
    pub acked: u32,
    pub examined: u32,
    pub bytes: i64,
    pub next: Instant,
}
impl InventoryRuntime {
    pub(super) async fn deliver_slice(
        &self,
        binding: ExecutionBinding,
        scan: &mut Scan,
        token: &CancellationToken,
    ) -> Result<Pass, WorkerFailure> {
        let now = || self.clock.now.now();
        let started = now();
        let deadline = self.clock.deadline();
        let expiry = self.expiry_wake(binding, scan, deadline, token).await;
        let policy = self.clock.policy;
        let mut pass = Pass {
            acked: 0,
            examined: 0,
            bytes: 0,
            next: started,
        };
        while pass.examined < policy.delivery.get()
            && !token.is_cancelled()
            && now() < deadline.instant()
        {
            let Some(candidate) = admit(
                deadline,
                token,
                self.delivery.next_head(binding, &scan.after),
            )
            .await
            else {
                // A local cutoff after an ACK is a completed slice. Keep its progress and
                // cursor. Explicit database failures below still retain their own backoff.
                if pass.acked > 0 || token.is_cancelled() {
                    break;
                }
                return Err(WorkerFailure::PendingReports);
            };
            let Some(head) = candidate.map_err(|_| WorkerFailure::PendingReports)? else {
                // A successful sweep can expose successors behind the cursor.
                // An entire unsuccessful sweep sleeps even when it spanned many slices.
                if scan.end_sweep() {
                    continue;
                }
                pass.next = scan.next_retry(now());
                break;
            };
            pass.examined += 1;
            if let Some(pause) = scan.blocked.get_mut(&head.id) {
                pause.seen = true;
                if pause.until > now() {
                    scan.after = head.scope;
                    continue;
                }
            }
            if head.charge <= policy.delivery_bytes
                && head.charge > policy.delivery_bytes - pass.bytes
            {
                tracing::debug!(target:"rss_mdm.inventory_wait",tenant=%binding.tenant(), deferred_report=%head.id, admitted_bytes=pass.bytes, next_charge=head.charge, "Inventory byte allowance exhausted");
                // It will be first with a fresh byte allowance.
                break;
            }
            if token.is_cancelled() || now() >= deadline.instant() {
                break;
            }
            let started_head = now();
            let outcome = if head.charge > policy.delivery_bytes {
                Attempt::Failed(WorkerFailure::PendingReports)
            } else {
                // Reserve even when the downstream result is uncertain.
                pass.bytes += head.charge;
                self.deliver_head(binding, &head, deadline, token).await
            };
            tracing::debug!(target:"rss_mdm.inventory_wait", tenant=%binding.tenant(), report=%head.id,started_us=started_head.saturating_duration_since(self.clock.origin).as_micros() as u64, at_us=now().saturating_duration_since(self.clock.origin).as_micros() as u64,
                outcome=?outcome, charge=head.charge, "Inventory stream head");
            match outcome {
                Attempt::Acknowledged => {
                    pass.acked += 1;
                    scan.progressed = true;
                    scan.blocked.remove(&head.id);
                }
                other => {
                    let failed = matches!(other, Attempt::Failed(_));
                    if let Attempt::Failed(phase) = other {
                        let event = if head.charge > policy.delivery_bytes {
                            "mdm_inventory_report_exceeds_read_budget"
                        } else {
                            "mdm_inventory_delivery_failure"
                        };
                        let stream = format!("{:x}", sha2::Sha256::digest(head.scope.as_bytes()));
                        eprintln!(
                            "{}",
                            serde_json::json!({"event":event,"phase":phase,"tenant":binding.tenant().to_string(),"epoch":binding.epoch().get(),"reportId":head.id,"scopeHash":&stream[..24],"requiredBytes":head.charge,"configuredBytes":policy.delivery_bytes})
                        );
                    }
                    let delay = if matches!(other, Attempt::Busy) {
                        CONTENTION
                    } else {
                        IDLE
                    };
                    scan.blocked.insert(
                        head.id,
                        Pause {
                            until: now() + delay,
                            failed,
                            seen: true,
                        },
                    );
                }
            }
            scan.after = head.scope;
        }
        pass.next = expiry.map_or(pass.next, |at| at.min(pass.next));
        Ok(pass)
    }

    async fn expiry_wake(
        &self,
        binding: ExecutionBinding,
        scan: &mut Scan,
        deadline: Deadline,
        token: &CancellationToken,
    ) -> Option<Instant> {
        let started = self.clock.now.now();
        if let Some((at, _)) = scan.expiry_retry.filter(|(at, _)| *at > started) {
            return Some(at);
        }
        scan.expiry_retry = None;
        // Bound the read independently so the sealed queue retains an admission window.
        let hint_cutoff =
            Deadline::at(deadline.instant().min(started + self.clock.policy.pass / 4));
        let hint = admit(hint_cutoff, token, self.delivery.next_expiry(binding)).await;
        let (delay, failed) = match hint {
            None if token.is_cancelled() => return None,
            Some(Ok(None)) => return None,
            Some(Ok(Some(ms))) if ms > 0 => {
                return started.checked_add(Duration::from_millis(ms as u64));
            }
            Some(Ok(Some(_)))
                if !token.is_cancelled() && self.clock.now.now() < deadline.instant() =>
            {
                match self.delivery.expire_due(binding, deadline).await {
                    Ok(0) => (CONTENTION, false),
                    Ok(_) => return Some(self.clock.now.now()),
                    Err(_) => (IDLE, true),
                }
            }
            Some(Ok(_)) => return Some(started),
            None | Some(Err(_)) => (IDLE, true),
        };
        let next = self.clock.now.now() + delay;
        scan.expiry_retry = Some((next, failed));
        if failed {
            eprintln!(
                "{}",
                serde_json::json!({"event":"mdm_inventory_expiry_deferred","tenant":binding.tenant().to_string()})
            );
        }
        Some(next)
    }

    async fn deliver_head(
        &self,
        binding: ExecutionBinding,
        head: &DeliveryHead,
        deadline: Deadline,
        token: &CancellationToken,
    ) -> Attempt {
        let mut tx = match admit(deadline, token, self.delivery.execution(binding)).await {
            Some(Ok(tx)) => tx,
            Some(Err(e)) => return Attempt::storage(e, WorkerFailure::ReportAuthority),
            None => return Attempt::Deferred,
        };
        let protected = self.clock.now.now();
        let admission = admit(
            deadline,
            token,
            self.delivery.lock_head(&mut tx, binding, head),
        )
        .await;
        let outcome = match admission {
            Some(Ok(Some(report)))
                if !token.is_cancelled() && self.clock.now.now() < deadline.instant() =>
            {
                match self.submit(binding, &report, deadline).await {
                    Ok(()) => self
                        .delivery
                        .acknowledge(tx, &report, deadline)
                        .await
                        .map_or_else(
                            |e| Attempt::storage(e, WorkerFailure::DeliveryProgress),
                            |()| Attempt::Acknowledged,
                        ),
                    Err(outcome) => {
                        let _ =
                            tokio::time::timeout_at(deadline.instant().into(), tx.rollback()).await;
                        outcome
                    }
                }
            }
            Some(Ok(_)) => {
                let _ = tokio::time::timeout_at(deadline.instant().into(), tx.rollback()).await;
                Attempt::Busy
            }
            None => Attempt::Deferred,
            Some(Err(e)) => {
                let _ = tokio::time::timeout_at(deadline.instant().into(), tx.rollback()).await;
                Attempt::storage(e, WorkerFailure::PendingReports)
            }
        };
        tracing::debug!(target:"rss_mdm.inventory_wait", report=%head.id, protected_us=self.clock.now.now().saturating_duration_since(protected).as_micros() as u64, "Inventory source transaction");
        outcome
    }

    async fn submit(
        &self,
        binding: ExecutionBinding,
        report: &DurableReport,
        deadline: Deadline,
    ) -> Result<(), Attempt> {
        if report.scope().tenant() != binding.tenant() || report.expected_epoch() != binding.epoch()
        {
            return Err(Attempt::Failed(WorkerFailure::ReportAuthority));
        }
        let authority = ReportAuthority(report);
        let lifecycle = LifecycleGrant::verify(&authority, report.scope().clone())
            .map_err(|_| Attempt::Failed(WorkerFailure::ReportAuthority))?;
        let verified =
            VerifiedBatch::verify(&authority, report.scope().clone(), report.batch().clone())
                .map_err(|_| Attempt::Failed(WorkerFailure::ReportAuthority))?;
        let retry_seconds = 86_400;
        let safety_seconds = 3_600;
        let baseline_seconds = 3_600;
        let policy = rss_observation::Policy::new(retry_seconds, safety_seconds, baseline_seconds)
            .expect("fixed inventory observation policy");
        self.observation
            .activate(&lifecycle, None, &policy, deadline)
            .await
            .map_err(|e| observation_error(e, WorkerFailure::ObservationActivate))?;
        match self.observation.receive(&verified, deadline).await {
            // RSS confirms expiry only after matching the already-accepted fingerprint.
            Err(e) if e.kind() != rss_observation::ErrorKind::HistoryExpired => {
                Err(observation_error(e, WorkerFailure::ObservationReceive))
            }
            _ => Ok(()),
        }
    }
}

fn observation_error(error: rss_observation::Error, phase: WorkerFailure) -> Attempt {
    use rss_observation::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::CommitUnknown
            | ErrorKind::Storage
            | ErrorKind::Deadline
            | ErrorKind::RollbackFailed
    ) {
        eprintln!(
            "{}",
            serde_json::json!({"event":"mdm_inventory_delivery_deferred","phase":phase,"kind":format!("{:?}",error.kind())})
        );
    }
    match error.kind() {
        ErrorKind::CommitUnknown => Attempt::Unknown,
        ErrorKind::Storage | ErrorKind::Deadline | ErrorKind::RollbackFailed => Attempt::Deferred,
        _ => Attempt::Failed(phase),
    }
}

/// Only read-side admissions can be dropped on shutdown. Owners settle admitted writes.
async fn admit<T>(
    deadline: Deadline,
    token: &CancellationToken,
    read: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! { biased;
        () = token.cancelled() => None,
        () = tokio::time::sleep_until(deadline.instant().into()) => None,
        value = read => Some(value)
    }
}
