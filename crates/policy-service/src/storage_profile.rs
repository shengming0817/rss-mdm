//! Fixed, owner-owned SQL. Only these source literals can select objects.
use rss_mdm_install_support::StorageProfile;
pub(crate) struct Statements {
    pub admission: &'static str,
    pub events_event_device_current_in_1: &'static str,
    pub events_event_scope_in_1: &'static str,
}
macro_rules! define_storage {
    ($module:ident, $policy_schema:literal, $access_schema:literal, $policy_versions:literal, $policy_assignments:literal) => {
        mod $module {
            pub(super) const SQL: super::Statements = super::Statements {
                admission: concat!("SELECT NOT EXISTS(SELECT FROM pg_class WHERE oid IN ('", $policy_schema, "policies'::regclass,'", $policy_versions, "'::regclass,'", $policy_assignments, "'::regclass,'", $access_schema, "collection_runs'::regclass) AND (relkind<>'r' OR NOT relrowsecurity OR NOT relforcerowsecurity))
 AND NOT EXISTS(SELECT FROM unnest(ARRAY['tenant_id','scope','id','result','attempts','evidence','sequence','sealed_at']) AS required(name)
 WHERE NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='", $access_schema, "collection_runs'::regclass AND attname=required.name AND attnum>0 AND NOT attisdropped))"),
                events_event_device_current_in_1: concat!("SELECT EXISTS (SELECT 1 FROM ", $access_schema, "devices WHERE tenant_id = CAST($1 AS uuid) AND id = $2 AND state = 'active')"),
                events_event_scope_in_1: concat!("SELECT channel FROM ", $access_schema, "devices WHERE tenant_id = CAST($1 AS uuid) AND id = $2"),
            };
        }
    };
}
define_storage!(
    mdm,
    "mdm_policy.",
    "mdm_access.",
    "mdm_policy.versions",
    "mdm_policy.assignments"
);
define_storage!(
    da,
    "rss_da.",
    "rss_da.",
    "rss_da.policy_versions",
    "rss_da.policy_assignments"
);
pub(crate) const fn sql(profile: StorageProfile) -> &'static Statements {
    match profile {
        StorageProfile::Mdm => &mdm::SQL,
        StorageProfile::Da => &da::SQL,
    }
}
