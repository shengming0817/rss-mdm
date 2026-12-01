//! One bounded cross-owner read, not a per-rule/per-group round-trip loop.
use super::*;
use std::collections::BTreeSet;
impl Compliance {
    /// The captured build's input cut, before later equivalent heads are considered at publication.
    pub(super) async fn dirty_group_inputs(
        &self,
        tx: &mut PgTransaction<'_>,
        groups: &[GroupInput],
    ) -> Result<BTreeSet<Uuid>> {
        let cuts: Vec<_> = groups
            .iter()
            .filter_map(|g| {
                g.asset_cut
                    .as_ref()
                    .map(|cut| serde_json::json!({"id":g.id, "cut":cut.to_json()}))
            })
            .collect();
        if cuts.is_empty() {
            return Ok(BTreeSet::new());
        }
        let tenant = tx.tenant_id().to_string();
        let dirty: Vec<Uuid> = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar(include_str!("capture-dirty.sql"))
                        .bind(tenant)
                        .bind(Value::Array(cuts))
                        .fetch_all(c)
                        .await
                })
            })
            .await?;
        Ok(dirty.into_iter().collect())
    }
    pub(crate) async fn inputs_current(
        &self,
        tx: &mut PgTransaction<'_>,
        inputs: &[Input],
    ) -> Result<BTreeSet<Uuid>> {
        if inputs.len() > 100 {
            return Err(Error::Unavailable(Failure::ComplianceStorage).into());
        }
        for input in inputs {
            stored(input.validate())?;
        }
        let mut coordinates = std::collections::BTreeMap::new();
        for input in inputs {
            for g in &input.groups {
                let key = (g.id, g.revision, g.member_set, g.member_version);
                coordinates.entry(key).or_insert(
                    rss_mdm_group_postgres::sources::CurrentMembership {
                        id: g.id,
                        revision: g.revision,
                        member_set: g.member_set,
                        member_version: g.member_version,
                    },
                );
            }
        }
        let coordinates = coordinates.into_values().collect::<Vec<_>>();
        let current = checked(self.groups.current_memberships_in(tx, &coordinates).await?)?;
        let current = current.into_iter().map(|state| {
            let cut = state.input_version.as_deref().map(rss_mdm_inventory::AssetCut::from_input_version)
                .transpose().map_err(|_|Error::Unavailable(Failure::ComplianceStorage))?;
            let m=state.membership;
            Ok(serde_json::json!({"id":m.id,"revision":m.revision,"member_set":m.member_set,"member_version":m.member_version,"assetCut":cut}))
        }).collect::<Result<Vec<_>>>()?;
        let current = checked_input(serde_json::to_string(&current))?;
        let tenant = tx.tenant_id().to_string();
        let document = checked_input(serde_json::to_string(inputs))?;
        let ids: Vec<String> = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar(include_str!("inputs-current.sql"))
                        .bind(tenant)
                        .bind(document)
                        .bind(current)
                        .fetch_all(c)
                        .await
                })
            })
            .await?;
        ids.into_iter()
            .map(|s| stored(Uuid::parse_str(&s)))
            .collect()
    }
}
