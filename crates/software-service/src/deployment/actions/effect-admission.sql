-- Conflict uses the installed family and target. Only an exact, authenticated observation proves a step.
WITH wanted AS (
    SELECT value AS package, jsonb_build_object('identity',value->'identity','target',value->'target') AS family
    FROM jsonb_array_elements($2::jsonb->'packages')
), effects AS (
    SELECT r.* FROM mdm_software_deployment.action_runs r
    WHERE r.tenant_id=$1::uuid AND r.device=ANY($3::uuid[]) AND ($7::uuid IS NULL OR r.id<>$7)
      AND ((r.software_effect->'target'=$2::jsonb->'target' AND r.software_effect->'resource'=$2::jsonb->'resource')
           OR EXISTS (SELECT FROM wanted WHERE r.software_effect->'packages' @> jsonb_build_array(family)))
), observations AS (
    SELECT r.*, r.software_effect=$2 AS same_plan,
           r.software_effect->'intent'=$2::jsonb->'intent' AS same_intent,
           EXISTS (SELECT FROM wanted WHERE r.software_effect->'packages' @> jsonb_build_array(family)) AS shares_family,
           EXISTS (SELECT FROM wanted, jsonb_array_elements(r.software_effect->'packages') seen
                   WHERE seen @> family AND seen<>package) AS changed_package
    FROM effects r
    WHERE result->>'effect' IN ('verified','failed') AND jsonb_typeof(result->'effectObservedAt')='number'
      AND (device=$8 OR
           (effect_association=$9 AND effect_association_version=$10 AND
            ($7::uuid IS NULL OR EXISTS (SELECT FROM mdm_software_deployment.action_runs original
               WHERE original.tenant_id=$1::uuid AND original.id=$7
                 AND original.effect_association=$9 AND original.effect_association_version=$10))))
), evidence AS (
    SELECT id, same_plan OR (same_intent AND $2::jsonb->'complete'='true'::jsonb
                            AND software_effect->'packages' @> ($2::jsonb->'packages')) AS covers,
           result->>'effect'='verified' AS verified,
           bool_or(result->>'effect'<>'verified' OR NOT same_intent OR
                   (NOT same_plan AND (NOT shares_family OR changed_package))) OVER
             (ORDER BY (result->>'effectObservedAt')::bigint DESC,(result->>'effectReceivedAt')::bigint DESC NULLS LAST,
                       created_at DESC,id DESC ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS superseded,
           (result->>'effectObservedAt')::bigint AS observed, (result->>'effectReceivedAt')::bigint AS received, created_at
    FROM observations
)
SELECT coalesce(bool_or(state->>'execution' IN ('unknown','waiting_reboot')
           OR ((state->>'execution'='running'
                OR (state->>'execution'='not_started' AND (result->'evidenceRun') IS NULL AND deadline>$5))
               AND state->>'cancellation'<>'confirmed'
               -- An intact retired native operation with no Execute cannot acquire
               -- another dispatch. Keep its history, but it no longer blocks admission.
               AND NOT (expected_epoch<current_setting('rss.execution_epoch')::bigint
                    AND software_effect->>'channel' IS NOT DISTINCT FROM 'mdm'
                    AND EXISTS(SELECT FROM mdm_software_deployment.operations o
                        JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(o.tenant_id,o.id::text)
                        WHERE d.status IN('queued','published')
                          AND (o.tenant_id,o.id,o.device,o.expected_epoch)=
                              (effects.tenant_id,effects.id,effects.device,effects.expected_epoch))
                    AND NOT EXISTS(SELECT FROM mdm_windows.attempts a
                        WHERE a.tenant_id=effects.tenant_id AND a.operation=effects.id AND a.phase='execute')
                    AND NOT EXISTS(SELECT FROM mdm_apple.attempts a
                        WHERE a.tenant_id=effects.tenant_id AND a.operation=effects.id
                          AND a.phase='execute' AND a.state<>'pending')))),false) AS pending,
       max(created_at) FILTER(WHERE software_effect=$2 AND policy_version=$4 AND occurrence LIKE $6) AS last,
       (SELECT id FROM evidence WHERE verified AND covers AND NOT coalesce(superseded,false)
        ORDER BY observed DESC,received DESC NULLS LAST,created_at DESC,id DESC LIMIT 1) AS satisfied,
       count(*) FILTER(WHERE software_effect=$2 AND policy_version=$4 AND result->>'effect'='failed') AS failures,
       count(*) FILTER(WHERE software_effect=$2 AND policy_version=$4 AND occurrence LIKE $6) AS attempts
FROM effects
