-- Each pair attempted the same full calculation. One was superseded and one
-- published an unchanged empty set. Derive both request and receipt from the
-- real initial build, keeping task, generation and serialized identities aligned.
WITH initial AS MATERIALIZED (
 SELECT b.*, j.input task_input, j.expected_epoch
 FROM mdm_group.groups g
 JOIN mdm_group.member_runs b ON (b.tenant_id,b.id)=(g.tenant_id,g.member_set)
 JOIN mdm_assets.group_tasks j ON (j.tenant_id,j.id)=(b.tenant_id,b.id)
 WHERE g.tenant_id=$1::uuid AND g.id=$2
), attempts AS MATERIALIZED (
 SELECT b.tenant_id, b.group_id, md5(b.id::text||':'||i)::uuid id,
        b.base_revision, b.rule_version,b.input_version,b.as_of,b.authority_version,
        b.base_calculation+1+(i-1)/2 generation, i%2=0 published,
        convert_from(b.input,'UTF8')::jsonb request, convert_from(b.receipt,'UTF8')::jsonb receipt,
        b.task_input, b.expected_epoch
 FROM initial b CROSS JOIN generate_series(1,$3::int) i
), documents AS (
 SELECT a.*,convert_to((request||jsonb_build_object('id',id,'base_calculation',generation,
          'selection',jsonb_build_object('full','requested')))::text,'UTF8') body FROM attempts a
), runs AS (
 INSERT INTO mdm_group.member_runs(tenant_id,id,group_id,base_revision,rule_version,input_version,
    fingerprint,input,phase,as_of,base_calculation,floor_revision,receipt,authority_version)
 SELECT tenant_id,id,group_id,base_revision,rule_version,input_version,sha256(body),body,
    CASE WHEN published THEN 'published' ELSE 'superseded' END,as_of,generation,generation,
    CASE WHEN published THEN convert_to(jsonb_set(jsonb_set(receipt,'{operation}',to_jsonb(id)),
      '{group,calculation_revision}',to_jsonb(generation+1))::text,'UTF8') END,
    CASE WHEN published THEN authority_version END FROM documents RETURNING tenant_id,id
), tasks AS (
 INSERT INTO mdm_assets.group_tasks(tenant_id,id,target,expected_epoch,kind,input,completed,failure)
 SELECT a.tenant_id,a.id,a.group_id,a.expected_epoch,'group',
        a.task_input||jsonb_build_object('authority','[]'::jsonb,'automatic',false),true,
        CASE WHEN NOT a.published THEN 'superseded' END
 FROM attempts a JOIN runs r USING(tenant_id,id) RETURNING id
)
UPDATE mdm_group.groups g SET member_set=last.id,calculation_revision=last.generation+1
FROM (SELECT a.* FROM attempts a JOIN tasks t USING(id) WHERE a.published
      ORDER BY a.generation DESC LIMIT 1) last
WHERE (g.tenant_id,g.id)=(last.tenant_id,last.group_id)
RETURNING last.task_input->'asset_cut'
