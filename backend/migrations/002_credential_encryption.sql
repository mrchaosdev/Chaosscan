-- custom_headers/login_config carry live secrets (cookies, bearer tokens,
-- login passwords) that the worker needs verbatim to run authenticated
-- scans. New rows written with RULESCAN_CREDENTIAL_KEY set store AES-256-GCM
-- ciphertext here instead of the plaintext custom_headers/login_config
-- columns (which are kept, and still used, for rows written without a key
-- configured). See backend/src/crypto.rs.
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS custom_headers_enc TEXT;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS login_config_enc TEXT;
