INSERT INTO rss_da.psso_challenges
       (tenant_id, id, purpose, nonce_digest, expires_at, context, consumed)
VALUES ($1::uuid, $2, 'login', $3, $4, '{}', true)
ON CONFLICT (tenant_id, id) DO NOTHING
RETURNING expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
