PRAGMA foreign_keys = ON;

-- Wipe stored payloads and secrets that finished requests and sessions no
-- longer need. The code now clears these when a request or session finishes;
-- this scrubs rows left behind before that change.

-- Proxy request payloads (headers, body) may hold user content and are only
-- needed until execution.
UPDATE proxy_requests
  SET request_headers_json = NULL, request_body_base64 = NULL
  WHERE status NOT IN ('PENDING_APPROVAL', 'APPROVED')
    AND (request_headers_json IS NOT NULL OR request_body_base64 IS NOT NULL);

-- Session secrets and cached App Store Connect JWTs of finished sessions.
UPDATE git_sessions
  SET session_secret_ciphertext = NULL
  WHERE status IN ('USED', 'DENIED', 'EXPIRED')
    AND session_secret_ciphertext IS NOT NULL;

UPDATE release_sessions
  SET session_secret_ciphertext = NULL, asc_jwt_ciphertext = NULL
  WHERE status IN ('CLOSED', 'EXPIRED', 'DENIED')
    AND (session_secret_ciphertext IS NOT NULL OR asc_jwt_ciphertext IS NOT NULL);

-- Revoked credentials are never reactivated (reconnecting saves a new
-- ciphertext), so drop theirs. The column is NOT NULL, hence the empty blob.
UPDATE linked_accounts
  SET refresh_token_ciphertext = X'', credential_epk = NULL
  WHERE status <> 'active'
    AND (length(refresh_token_ciphertext) > 0 OR credential_epk IS NOT NULL);
