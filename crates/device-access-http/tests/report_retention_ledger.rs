//! The audited reclaim and archive boundary on an independent Ledger-enabled DA installation.
use anyhow::Result;
use uuid::Uuid;
#[path = "foundation/inputs.rs"]
mod inputs;
use inputs::Inputs;
#[path = "foundation/installation.rs"]
mod installation;
#[path = "report_retention_ledger/cases.rs"]
mod report_retention_ledger;
