WITH inputs AS MATERIALIZED(SELECT * FROM jsonb_to_recordset($2::jsonb) x(rule uuid,revision bigint,"assetCut" jsonb,definition jsonb,groups jsonb)),
    memberships AS MATERIALIZED(SELECT * FROM jsonb_to_recordset($3::jsonb) m(id uuid,revision bigint,member_set uuid,member_version bigint,"assetCut" jsonb)),
    cut_values AS MATERIALIZED(SELECT x."assetCut" AS cut FROM inputs x UNION SELECT m."assetCut" FROM memberships m WHERE m."assetCut" IS NOT NULL),
    cuts AS MATERIALIZED(SELECT c.cut,v.* FROM cut_values c CROSS JOIN LATERAL mdm.asset_cut_context(c.cut) v),
    eligible AS MATERIALIZED (SELECT x.* FROM inputs x
    JOIN mdm_compliance.rules r ON r.tenant_id=$1::uuid AND r.id=x.rule
    JOIN mdm_compliance.versions v ON (v.tenant_id,v.rule_id,v.revision)=(r.tenant_id,r.id,r.revision)
    WHERE r.enabled AND r.revision=x.revision AND v.definition=x.definition)
    SELECT x.rule::text FROM eligible x
    WHERE NOT EXISTS(
      SELECT 1 FROM jsonb_to_recordset(x.groups) g(id uuid,revision bigint,"memberSet" uuid,"memberVersion" bigint,"assetCut" jsonb,ready boolean)
      WHERE NOT g.ready OR NOT EXISTS(SELECT 1 FROM memberships m
       WHERE m.id=g.id AND m.revision=g.revision AND m.member_set IS NOT DISTINCT FROM g."memberSet" AND m.member_version=g."memberVersion"
       AND (m."assetCut" IS NULL OR NOT EXISTS(
         SELECT FROM cuts k CROSS JOIN LATERAL mdm.asset_change_ranges(k.epoch,k.visibility,k.ancestors) r
         CROSS JOIN LATERAL (
           SELECT FROM mdm.asset_changes c WHERE c.tenant_id=$1::uuid AND c.source_epoch=r.event_epoch
            AND c.writer_xid BETWEEN r.lo AND r.hi
            AND NOT mdm.asset_context_contains(k.epoch,k.visibility,k.ancestors,c.source_epoch,c.writer_xid)
            AND (c.kind IN ('device','source','credential') OR EXISTS(
              SELECT FROM mdm_assets.group_fields f WHERE f.tenant_id=c.tenant_id AND f.group_id=g.id AND f.field=ANY(c.fields)))
           LIMIT 1
         ) dirty WHERE k.cut=m."assetCut"
       )))
    )
    AND NOT EXISTS(
      SELECT FROM cuts k CROSS JOIN LATERAL mdm.asset_change_ranges(k.epoch,k.visibility,k.ancestors) r
      CROSS JOIN LATERAL (
        SELECT FROM mdm.asset_changes c WHERE c.tenant_id=$1::uuid AND c.source_epoch=r.event_epoch
         AND c.writer_xid BETWEEN r.lo AND r.hi
         AND NOT mdm.asset_context_contains(k.epoch,k.visibility,k.ancestors,c.source_epoch,c.writer_xid)
         -- Only a relevant event needs the device's historical Group membership.
         AND CASE WHEN c.kind IN ('device','source','credential') OR EXISTS(
           SELECT FROM mdm_compliance.fields f WHERE f.tenant_id=c.tenant_id AND f.rule_id=x.rule AND f.field=ANY(c.fields))
          THEN c.identity->>'device' IS NULL OR jsonb_array_length(x.groups)=0 OR EXISTS(
           SELECT FROM mdm_group.input_candidate_groups(ARRAY(SELECT (g->>'id')::uuid FROM jsonb_array_elements(x.groups) g),
               ARRAY[(c.identity->>'device')::uuid])) ELSE false END
        LIMIT 1
      ) dirty WHERE k.cut=x."assetCut"
    )
