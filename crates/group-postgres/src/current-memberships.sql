SELECT x.id,x.revision,x.member_set,x.member_version,CASE WHEN g.kind<>'static' THEN head.input_version END
FROM jsonb_to_recordset($2::jsonb) x(id uuid,revision bigint,member_set uuid,member_version bigint)
JOIN mdm_group.groups g ON g.tenant_id=$1::uuid AND g.id=x.id
JOIN mdm_group.source_state s ON(s.tenant_id,s.group_id)=(g.tenant_id,g.id)
LEFT JOIN mdm_group.member_runs head ON(head.tenant_id,head.id)=(g.tenant_id,g.member_set)
LEFT JOIN mdm_group.member_runs frozen ON(frozen.tenant_id,frozen.id)=(g.tenant_id,x.member_set)
WHERE NOT g.deleted AND g.asset_context='endpoint'
AND s.definition_version=x.revision AND g.member_version=x.member_version AND mdm_group.group_current(g.id)
AND (x.member_set IS NULL AND g.kind='static' AND x.member_version=0
OR frozen.group_id=g.id AND frozen.phase='published'
AND (convert_from(frozen.receipt,'UTF8')::jsonb->'group'->>'member_version')::bigint=x.member_version AND frozen.rule_version IS NOT DISTINCT FROM g.rule_version)
