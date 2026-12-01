//! Bound the encoded documents before admitting another device to the assessment page.
use super::{Assessment, PgConnection, Result, Serialize, TenantId, Uuid, corrupt, tenant};
use rss_mdm_agent_wire::DeviceId;
use std::io::{ErrorKind, Write};

/// Maximum devices in one evaluation transaction.
pub const RESULT_PAGE_SIZE: usize = 64;
const DOCUMENT_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct Document(Vec<u8>);
impl Write for Document {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > DOCUMENT_BYTES - self.0.len() {
            return Err(ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One page retains only validated JSON, bounded by the per-document budget times the page width.
#[derive(Default)]
pub struct ResultPage {
    devices: Vec<Uuid>,
    documents: Vec<String>,
}
impl ResultPage {
    /// Return false when this assessment exceeds the byte budget.
    pub fn push<F: Serialize>(
        &mut self,
        device: DeviceId,
        assessment: &Assessment<F>,
    ) -> Result<bool> {
        if self.devices.len() == RESULT_PAGE_SIZE {
            return Err(corrupt());
        }
        assessment.validate().map_err(|_| corrupt())?;
        let mut encoded = Document::default();
        if let Err(e) = serde_json::to_writer(&mut encoded, assessment) {
            if e.io_error_kind() == Some(ErrorKind::FileTooLarge) {
                return Ok(false);
            }
            return Err(corrupt());
        }
        let json = String::from_utf8(encoded.0).map_err(|_| corrupt())?;
        self.devices.push(device.into_uuid());
        self.documents.push(json);
        Ok(true)
    }
    /// Insert the complete page in the caller's transaction. PostgreSQL's canonical JSON
    /// may expand on rendering, so a second byte check covers the exact installed constraint.
    pub async fn insert(self, c: &mut PgConnection, t: TenantId, task: Uuid) -> Result<bool> {
        tenant(c, t).await?;
        let count = self.devices.len();
        if count == 0 {
            return Ok(true);
        }
        let written=sqlx::query("WITH page AS MATERIALIZED (SELECT device,raw::jsonb AS doc FROM unnest($3::uuid[],$4::text[]) p(device,raw))
            INSERT INTO mdm_compliance.results(tenant_id,task,rule_id,rule_revision,device,evaluated_at,document)
            SELECT $1::uuid,$2,(doc->>'ruleId')::uuid,(doc->>'ruleVersion')::bigint,device,(doc->>'evaluatedAt')::bigint,doc
            FROM page WHERE NOT EXISTS(SELECT FROM page WHERE octet_length(doc::text)>$5)")
            .bind(t.to_string()).bind(task).bind(self.devices).bind(self.documents).bind(DOCUMENT_BYTES as i32).execute(c).await?;
        match written.rows_affected() {
            0 => Ok(false),
            n if n == count as u64 => Ok(true),
            _ => Err(corrupt()),
        }
    }
}
