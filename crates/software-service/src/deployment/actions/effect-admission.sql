-- Unresolved effects block competing deliveries. Only the latest observed completion may satisfy a request.
WITH effects AS (
    SELECT r.* FROM mdm_software_deployment.action_runs r
    WHERE r.tenant_id=$1::uuid AND r.device=ANY($3::uuid[]) AND ($7::uuid IS NULL OR r.id<>$7)
      AND r.software_effect->'target'=$2::jsonb->'target'
      AND (r.software_effect->'resource'=$2::jsonb->'resource' OR EXISTS(SELECT FROM jsonb_object_keys($2::jsonb->'packageVersions') k WHERE (r.software_effect->'packageVersions') ? k))
)
SELECT coalesce(bool_or(state->>'execution' IN ('unknown','waiting_reboot')
           OR ((state->>'execution'='running'
                OR (state->>'execution'='not_started' AND deadline>$5))
               AND state->>'cancellation'<>'confirmed')),false),
       max(created_at) FILTER(WHERE software_effect=$2 AND policy_version=$4 AND occurrence LIKE $6),
       coalesce((SELECT (device=$8 OR
                        (effect_association=$9 AND effect_association_version=$10 AND
                         ($7::uuid IS NULL OR EXISTS(SELECT FROM mdm_software_deployment.action_runs original
                           WHERE original.tenant_id=$1::uuid AND original.id=$7
                             AND original.effect_association=$9 AND original.effect_association_version=$10))))
                    AND (software_effect=$2 OR (
                         software_effect->'intent'=$2::jsonb->'intent'
                         AND software_effect->'complete'='true'::jsonb AND $2::jsonb->'complete'='true'::jsonb
                         AND (software_effect->'packageVersions') @> ($2::jsonb->'packageVersions')))
                    AND result->>'effect'='verified'
                 FROM effects
                 WHERE result->>'effect' IN ('verified','failed')
                   AND jsonb_typeof(result->'effectObservedAt')='number'
                 ORDER BY (result->>'effectObservedAt')::bigint DESC,(result->>'effectReceivedAt')::bigint DESC NULLS LAST,
                          created_at DESC,id DESC LIMIT 1),false),
       count(*) FILTER(WHERE software_effect=$2 AND policy_version=$4 AND result->>'effect'='failed'),
       count(*) FILTER(WHERE software_effect=$2 AND policy_version=$4 AND occurrence LIKE $6)
FROM effects
