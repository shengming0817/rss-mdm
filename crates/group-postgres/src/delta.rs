//! Compare immutable decision pages. An absent value shadows older sparse decisions.
use crate::{store::input, *};
use rss_mdm_agent_wire::ObjectRef;
use rss_mdm_group::OperationId;
use rss_transactional_messaging_postgres::PgTransaction;
use sqlx::Row;
use std::collections::BTreeMap;

impl GroupStore {
    pub(crate) async fn decision_difference_in(
        &self,
        tx: &mut PgTransaction<'_>,
        build: &MemberBuild,
        previous: Option<OperationId>,
    ) -> InTransaction<DifferenceStep> {
        const PAGE: usize = 1000;
        let id = build.request.id;
        let tenant = tx.tenant_id().to_string();
        let after = build.difference_cursor;
        let new = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query(
                        "SELECT object_kind,object_id,decision
                FROM mdm_group.member_rows WHERE tenant_id=$1::uuid AND run_id=$2::uuid
                AND ($3::smallint IS NULL OR (object_kind,object_id)>($3,$4::uuid))
                ORDER BY object_kind,object_id LIMIT $5",
                    )
                    .bind(tenant)
                    .bind(id.to_string())
                    .bind(after.map(ObjectRef::kind))
                    .bind(after.map(ObjectRef::uuid))
                    .bind(PAGE as i64)
                    .fetch_all(c)
                    .await
                })
            })
            .await?;
        let mut more = new.len() == PAGE;
        let mut keys = BTreeMap::<ObjectRef, (Option<String>, Option<String>)>::new();
        for row in new {
            keys.entry(crate::storage::object(&row)?).or_default().1 = row.try_get("decision")?;
        }
        if let Some(previous) = previous {
            let selected = build
                .request
                .selection
                .baseline()
                .map(|_| keys.keys().copied().collect());
            let old = crate::history::metadata(tx, previous, after, selected, PAGE, false).await?;
            more |= old.len() == PAGE;
            for row in old {
                keys.entry(crate::storage::object(&row)?).or_default().0 =
                    row.try_get("decision")?;
            }
        }
        more |= keys.len() > PAGE;
        let mut devices = Vec::new();
        let mut changed = Vec::new();
        let mut values = Vec::new();
        let mut semantic = false;
        for (key, (old, new)) in keys.into_iter().take(PAGE) {
            devices.push(key);
            // Source consumers distinguish an absent decision from an explicit NoMatch.
            semantic |= old != new;
            let matched = new.as_deref() == Some("match");
            if (old.as_deref() == Some("match")) != matched {
                changed.push(key);
                values.push(matched);
            }
        }
        let added = values.iter().filter(|v| **v).count() as i64;
        let removed = values.len() as i64 - added;
        let tenant = tx.tenant_id().to_string();
        let group = build.request.group.to_string();
        let revision = input!(
            build
                .request
                .base_calculation
                .checked_add(1)
                .ok_or(Rejection::VersionExhausted)
        );
        let last = devices.last().copied().or(after);
        tx.with_connection(move|c|Box::pin(async move {
            sqlx::query("INSERT INTO mdm_group.member_changes(tenant_id,run_id,object_kind,object_id,group_id,revision,added) SELECT $1::uuid,$2::uuid,k,d,$3::uuid,$4,v FROM unnest($5::smallint[],$6::uuid[],$7::boolean[]) a(k,d,v)")
                .bind(&tenant).bind(id.to_string()).bind(group).bind(revision).bind(changed.iter().map(|o|o.kind()).collect::<Vec<_>>()).bind(changed.iter().map(|o|o.uuid()).collect::<Vec<_>>()).bind(values).execute(&mut *c).await?;
            sqlx::query("UPDATE mdm_group.member_runs SET diff_cursor_kind=$3,diff_cursor=$4,added=added+$5,removed=removed+$6,phase=$7,semantics_changed=semantics_changed OR $8 WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(tenant).bind(id.to_string()).bind(last.map(ObjectRef::kind)).bind(last.map(ObjectRef::uuid)).bind(added).bind(removed).bind(if more{"diff"}else{"ready"}).bind(semantic).execute(c).await?;
            Ok(())
        })).await?;
        Ok(Ok(DifferenceStep {
            build: input!(self.build_in(tx, id).await?),
            devices,
        }))
    }
}
