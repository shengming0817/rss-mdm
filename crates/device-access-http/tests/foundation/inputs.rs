use anyhow::Result;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{collections::BTreeMap, path::PathBuf};
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Database {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) name: String,
    pub(super) user: String,
    pub(super) ca_file: PathBuf,
    pub(super) password_file: PathBuf,
}
impl Database {
    pub fn options(&self) -> Result<PgConnectOptions> {
        Ok(PgConnectOptions::new()
            .host(&self.host)
            .port(self.port)
            .database(&self.name)
            .username(&self.user)
            .password(std::fs::read_to_string(&self.password_file)?.trim())
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert(&self.ca_file))
    }
    pub async fn pool(&self) -> Result<sqlx::PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(4)
            .connect_with(self.options()?)
            .await?)
    }
}
#[derive(serde::Deserialize)]
pub struct Identity {
    pub instance_id: String,
    pub target: [u8; 16],
    pub lineage: [u8; 16],
}
#[derive(serde::Deserialize)]
pub struct Inputs {
    pub installation: Identity,
    pub databases: BTreeMap<String, BTreeMap<String, Database>>,
    pub directory: PathBuf,
}
impl Inputs {
    pub fn database(&self, role: &str) -> &Database {
        &self.databases["da_foundation"][role]
    }
}
