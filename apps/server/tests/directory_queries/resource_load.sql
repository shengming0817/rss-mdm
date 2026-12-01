WITH template AS (
    SELECT revision, directory, convert_from(document,'UTF8')::jsonb AS header
    FROM mdm_resource.aggregates WHERE tenant_id=$2::uuid AND id='a-directory-script'
), names AS (
    SELECT $3 || lpad(n::text,5,'0') AS id,
        CASE WHEN n IN (1,$4-1,$4) THEN 'Égrappe Σ %_\'
             WHEN n%16=0 THEN 'Atelier'
             WHEN n%97=0 THEN NULL
             WHEN n%13=0 THEN 'Égrappe Σ xy\'
             ELSE 'Ordinary ' || n::text END AS name
    FROM generate_series(1,$4::integer) n
), headers AS (
    SELECT id, revision, directory, header,
        jsonb_strip_nulls(jsonb_build_object('name',name,'description',repeat('d',4096),'category','Other')) AS presentation
    FROM names CROSS JOIN template
), rows AS (
    SELECT id, revision,
        directory || jsonb_build_object('id',id,'presentation',presentation) AS directory,
        convert_to(jsonb_set(jsonb_set(jsonb_set(header,'{1}',to_jsonb($1::text)),'{2}',to_jsonb(id)),'{7}',presentation)::text,'UTF8') AS document
    FROM headers
)
INSERT INTO mdm_resource.aggregates(tenant_id,id,revision,directory,document,digest)
SELECT $1::uuid,id,revision,directory,document,sha256(document) FROM rows
