-- Policy accepts intents and observes their original progress; protocol workers remain Command-owned.
WITH required(relation) AS (VALUES
 ('mdm_apple.native_commands'),('mdm_windows.native_commands'),
 ('mdm_access.command_authorities'),('mdm_software_deployment.operations'),
 ('mdm_software_deployment.software_stage_evidence'),('mdm_software_deployment.requests'),('mdm_software_deployment.action_runs'),
 ('mdm_software_deployment.action_receipts'),('mdm_software_deployment.policy_recovery'),('mdm_software_deployment.agent_install_inputs'),
 ('mdm_flow.native_protection'),
 ('mdm_agent.bindings'),('mdm_access.authorization_rules'),('mdm_access.user_groups'),('mdm_access.api_keys')), columns(relation,col) AS (VALUES
 ('mdm_access.command_authorities','epoch'),('mdm_software_deployment.software_stage_evidence','wanted'),('mdm_software_deployment.software_stage_evidence','peer'),('mdm_software_deployment.software_stage_evidence','evidence_run'),('mdm_software_deployment.software_stage_evidence','expected_epoch'),
 ('mdm_software_deployment.operations','authority'),('mdm_software_deployment.operations','revision'),('mdm_software_deployment.operations','request'),
 ('mdm_software_deployment.action_runs','state'),('mdm_software_deployment.action_runs','result'),('mdm_software_deployment.action_runs','invocation'),('mdm_software_deployment.action_runs','source_objects'),('mdm_software_deployment.action_runs','software_effect'),
 ('mdm_software_deployment.policy_recovery','input_revision'),('mdm_software_deployment.agent_install_inputs','input_revision'),

 ('mdm_agent.bindings','execution_context'))
SELECT current_setting('transaction_isolation')='read committed'
 AND NOT EXISTS(SELECT FROM required r LEFT JOIN pg_class c ON c.oid=to_regclass(r.relation)
 WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
 OR NOT row_security_active(c.oid)
 OR (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid AND polpermissive AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))<>1
 OR NOT EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))
 AND NOT EXISTS(SELECT FROM columns r WHERE NOT EXISTS(SELECT FROM pg_attribute a
  WHERE a.attrelid=to_regclass(r.relation) AND a.attname=r.col AND a.attnum>0 AND NOT a.attisdropped))
