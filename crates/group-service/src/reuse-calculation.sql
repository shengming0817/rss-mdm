-- Only active builds at this generation and the current published set can win.
-- Qualify task metadata before decoding an eligible body.
WITH ids AS (
 SELECT b.id FROM mdm_group.member_runs b
 WHERE b.tenant_id=$1::uuid AND b.group_id=$2::uuid AND b.base_calculation=$5
   AND b.phase IN ('reading','diff','ready')
 UNION ALL
 SELECT g.member_set FROM mdm_group.groups g
 WHERE $8 AND $11 AND g.tenant_id=$1::uuid AND g.id=$2::uuid AND g.member_set IS NOT NULL
), candidates AS MATERIALIZED (
SELECT j.id,j.completed,b.input FROM ids c
JOIN mdm_group.member_runs b ON b.tenant_id=$1::uuid AND b.id=c.id
JOIN mdm_assets.group_tasks j ON (j.tenant_id,j.id)=(b.tenant_id,b.id)
WHERE b.rule_version IS NOT DISTINCT FROM $3 AND b.input_version=$4
 AND ($7::bigint IS NULL OR b.as_of=$7)
 AND j.kind='group' AND j.failure IS NULL AND (j.input->>'covered_inputs')::bigint=$9
 AND j.input->'authority'=$10::jsonb
 AND ($8 OR NOT j.completed)
)
SELECT b.id FROM candidates b
CROSS JOIN LATERAL jsonb_to_record(convert_from(b.input,'UTF8')::jsonb) AS frozen(sources jsonb,selection jsonb)
WHERE frozen.sources=$6::jsonb AND ($8 OR frozen.selection->>'full'='requested')
ORDER BY b.completed DESC,b.id LIMIT 1
