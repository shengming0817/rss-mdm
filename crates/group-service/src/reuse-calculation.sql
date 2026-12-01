-- Only active builds at this generation and the current published set can win.
-- Materialize their identifiers before comparing the serialized frozen sources.
WITH candidates AS MATERIALIZED (
 SELECT b.id FROM mdm_group.member_runs b
 WHERE b.tenant_id=$1::uuid AND b.group_id=$2::uuid AND b.base_calculation=$5
   AND b.phase IN ('reading','diff','ready')
 UNION ALL
 SELECT g.member_set FROM mdm_group.groups g
 WHERE $8 AND $11 AND g.tenant_id=$1::uuid AND g.id=$2::uuid AND g.member_set IS NOT NULL
)
SELECT j.id FROM candidates c
JOIN mdm_group.member_runs b ON b.tenant_id=$1::uuid AND b.id=c.id
JOIN mdm_assets.group_tasks j ON (j.tenant_id,j.id)=(b.tenant_id,b.id)
CROSS JOIN LATERAL jsonb_to_record(convert_from(b.input,'UTF8')::jsonb) AS frozen(sources jsonb,selection jsonb)
WHERE b.rule_version IS NOT DISTINCT FROM $3 AND b.input_version=$4
 AND ($7::bigint IS NULL OR b.as_of=$7)
 AND j.kind='group' AND j.failure IS NULL AND (j.input->>'covered_inputs')::bigint=$9
 AND j.input->'authority'=$10::jsonb
 AND ($8 OR NOT j.completed) AND ($8 OR frozen.selection->>'full'='requested')
 AND frozen.sources=$6::jsonb
ORDER BY j.completed DESC,j.id LIMIT 1
