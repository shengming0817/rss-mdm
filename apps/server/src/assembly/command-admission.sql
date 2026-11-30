WITH tables AS (
 SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='mdm_devices' AND c.relkind='r' AND c.relname IN('control_operations','control_requests','unmanage_runs','unmanage_receipts','control_recovery','unmanage_policy_recovery')
), sources(relation) AS (VALUES
    ('mdm.array_items'), ('mdm.array_versions'), ('mdm.asset_changes'),
    ('mdm.collection_definitions'), ('mdm.collection_results'), ('mdm.device_hardware_evidence'),
    ('mdm.field_versions'), ('mdm.inventory'), ('mdm.inventory_presence'),
    ('mdm.manual_assignments'), ('mdm_access.agent_bootstraps'), ('mdm_access.agent_configuration_keys'),
    ('mdm_access.agent_connection_versions'), ('mdm_access.agent_enrollment_settings'), ('mdm_access.agent_native_enrollments'),
    ('mdm_access.api_keys'), ('mdm_access.asset_authority_history'), ('mdm_access.authorization_rules'),
    ('mdm_access.certificate_grants'), ('mdm_access.certificate_issuances'), ('mdm_access.collection_items'),
    ('mdm_access.collection_runs'), ('mdm_access.collection_versions'), ('mdm_access.command_authorities'),
    ('mdm_access.credentials'), ('mdm_access.devices'), ('mdm_access.directory_endpoints'),
    ('mdm_access.enrollment_certificates'), ('mdm_access.enrollment_intents'), ('mdm_access.grants'),
    ('mdm_access.management_messages'), ('mdm_access.management_sessions'), ('mdm_access.registration_admission'),
    ('mdm_access.report_sources'), ('mdm_access.requests'), ('mdm_access.user_groups'),
    ('mdm_agent.bindings'), ('mdm_agent.task_attempts'), ('mdm_agent.task_polls'),
    ('mdm_agent.task_receipts'), ('mdm_agent_packages.releases'), ('mdm_apple.account_flows'),
    ('mdm_apple.ade_enrollments'), ('mdm_apple.attempts'), ('mdm_apple.channels'),
    ('mdm_apple.declarations'), ('mdm_apple.devices'), ('mdm_apple.native_commands'),
    ('mdm_apple.profiles'), ('mdm_apple.scep_attempts'), ('mdm_apple.status_reports'),
    ('mdm_apple.trust_deliveries'), ('mdm_assets.device_inventory_presence'), ('mdm_compliance.results'),
    ('mdm_content.manifests'), ('mdm_devices.associations'), ('mdm_devices.checkpoints'),
    ('mdm_devices.control_operations'), ('mdm_devices.control_recovery'), ('mdm_devices.control_requests'),
    ('mdm_devices.control_source_dispatch'), ('mdm_devices.members'), ('mdm_devices.object_changes'),
    ('mdm_devices.object_cuts'), ('mdm_devices.object_heads'), ('mdm_devices.object_versions'),
    ('mdm_devices.retirement_channels'), ('mdm_devices.retirement_policies'), ('mdm_devices.retirement_work'),
    ('mdm_devices.retirements'), ('mdm_devices.unmanage_policy_recovery'), ('mdm_devices.unmanage_receipts'),
    ('mdm_devices.unmanage_runs'), ('mdm_flow.native_protection'), ('mdm_group.groups'),
    ('mdm_group.member_changes'), ('mdm_group.member_runs'), ('mdm_inventory.collection_admission'),
    ('mdm_inventory.collection_native_checkins'), ('mdm_inventory.collection_output_chunks'), ('mdm_inventory.collection_policy_recovery'),
    ('mdm_inventory.collection_tasks'), ('mdm_pki.acknowledgements'), ('mdm_pki.certificates'),
    ('mdm_pki.installations'), ('mdm_pki.revocations'), ('mdm_pki.rotations'),
    ('mdm_pki.trust'), ('mdm_planning.configuration_claims'), ('mdm_planning.configuration_devices'),
    ('mdm_planning.configuration_execution_facts'), ('mdm_planning.configuration_objects'), ('mdm_planning.configuration_operations'),
    ('mdm_planning.configuration_receipts'), ('mdm_planning.configuration_recovery'), ('mdm_policy.assignments'),
    ('mdm_policy.event_batches'), ('mdm_policy.event_members'), ('mdm_policy.policies'),
    ('mdm_policy.triggers'), ('mdm_policy.versions'), ('mdm_policy.work'),
    ('mdm_recovery.agent_guards'), ('mdm_recovery.agent_materials'), ('mdm_recovery.entries'),
    ('mdm_recovery.filevault_custodies'), ('mdm_recovery.filevault_receipts'), ('mdm_recovery.filevault_sources'),
    ('mdm_recovery.native_actions'), ('mdm_recovery.recipient_selection'), ('mdm_recovery.versions'),
    ('mdm_recovery_tasks.agent_admission'), ('mdm_recovery_tasks.device_recovery'), ('mdm_recovery_tasks.operations'),
    ('mdm_recovery_tasks.policy_recovery'), ('mdm_recovery_tasks.requests'), ('mdm_recovery_tasks.runs'),
    ('mdm_registration_tasks.agent_admission'), ('mdm_registration_tasks.device_recovery'), ('mdm_registration_tasks.operations'),
    ('mdm_registration_tasks.policy_recovery'), ('mdm_registration_tasks.receipts'), ('mdm_registration_tasks.requests'),
    ('mdm_registration_tasks.runs'), ('mdm_resource.aggregates'), ('mdm_resource.immutable'),
    ('mdm_scope.scope_channel_results'), ('mdm_scope.scope_projection_runs'), ('mdm_scope.scope_results'),
    ('mdm_scope.scope_runs'), ('mdm_scope.scope_source_members'), ('mdm_scope.scopes'),
    ('mdm_script.agent_admission'), ('mdm_script.output_chunks'), ('mdm_script.policy_recovery'),
    ('mdm_script.receipts'), ('mdm_script.runs'), ('mdm_software.materials'),
    ('mdm_software.sources'), ('mdm_software.versions'), ('mdm_software_composition.projections'),
    ('mdm_software_composition.subjects'), ('mdm_software_composition.targets'), ('mdm_software_composition.withdrawals'),
    ('mdm_software_deployment.action_receipts'), ('mdm_software_deployment.action_runs'), ('mdm_software_deployment.agent_admission'),
    ('mdm_software_deployment.agent_install_inputs'), ('mdm_software_deployment.device_recovery'), ('mdm_software_deployment.device_source_dispatch'),
    ('mdm_software_deployment.operations'), ('mdm_software_deployment.policy_recovery'), ('mdm_software_deployment.requests'),
    ('mdm_software_deployment.software_binding_changes'), ('mdm_software_deployment.software_binding_revisions'), ('mdm_software_deployment.software_result_changes'),
    ('mdm_software_deployment.software_stage_evidence'), ('mdm_software_deployment.software_stage_stats'), ('mdm_software_deployment.software_stats_members'),
    ('mdm_software_release.aggregates'), ('mdm_task_signing.acknowledgements'), ('mdm_task_signing.heads'),
    ('mdm_task_signing.keys'), ('mdm_task_signing.versions'), ('mdm_webhook.compliance_sources'),
    ('mdm_webhook.deliveries'), ('mdm_webhook.events'), ('mdm_webhook.fanout'),
    ('mdm_webhook.key_heads'), ('mdm_webhook.key_materials'), ('mdm_webhook.operations'),
    ('mdm_webhook.subscriptions'), ('mdm_webhook.versions'), ('mdm_windows.attempt_frames'),
    ('mdm_windows.attempt_items'), ('mdm_windows.attempts'), ('mdm_windows.capabilities'),
    ('mdm_windows.capability_queries'), ('mdm_windows.collections'), ('mdm_windows.native_commands'),
    ('mdm_windows.push_channels'), ('mdm_windows.push_queries'), ('mdm_windows.trust_deliveries')
), rejected_sources AS (
 -- Restrictive policies may narrow access; only the tenant policy may grant it.
 SELECT source.relation FROM sources source
 LEFT JOIN pg_class c ON c.oid=to_regclass(source.relation)
 WHERE source.relation LIKE 'mdm%' AND (c.oid IS NULL OR (c.relkind='r' AND (
 NOT c.relrowsecurity OR NOT c.relforcerowsecurity
 OR (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid AND polpermissive AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))<>1
 OR NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant'
 AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))))
)
SELECT current_setting('server_encoding')='UTF8'
 AND current_setting('transaction_isolation')='read committed'
 AND (SELECT array_agg(relname::text ORDER BY relname)=ARRAY['control_operations','control_recovery','control_requests','unmanage_policy_recovery','unmanage_receipts','unmanage_runs'] FROM tables)
 AND NOT EXISTS(SELECT 1 FROM tables t WHERE relkind<>'r' OR relpersistence<>'p' OR NOT relrowsecurity OR NOT relforcerowsecurity OR relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)
  OR (SELECT count(*) FROM pg_policy WHERE polrelid=t.oid AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))<>1
  OR NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=t.oid AND polname='tenant' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
   AND lower(replace(regexp_replace(pg_get_expr(polqual,polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
   AND pg_get_expr(polqual,polrelid)=pg_get_expr(polwithcheck,polrelid)))
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid IN(SELECT oid FROM tables) AND NOT tgisinternal )
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='mdm_software_deployment.action_runs'::regclass AND tgname='software_results' AND tgfoid='mdm_software_deployment.advance_software_results()'::regprocedure AND tgenabled='O')
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='mdm_software_deployment.action_runs'::regclass AND tgname='software_result_updates' AND tgfoid='mdm_software_deployment.advance_software_results()'::regprocedure AND tgenabled='O')
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='mdm_software_deployment.software_stage_evidence'::regclass AND tgname='stage_evidence_changes' AND tgfoid='mdm_software_deployment.advance_software_results()'::regprocedure AND tgenabled='O')
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='mdm_agent.bindings'::regclass AND tgname='software_bindings' AND tgfoid='mdm_software_deployment.advance_software_bindings()'::regprocedure AND tgenabled='O')
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class IN(SELECT oid FROM tables))
 AND NOT EXISTS(SELECT 1 FROM rejected_sources),
 (SELECT string_agg(relation,', ' ORDER BY relation) FROM rejected_sources)
