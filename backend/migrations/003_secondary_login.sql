-- Second account's login config, used only by cross_account_access_probe to
-- test horizontal privilege escalation (does account B reach account A's
-- resources?). Same encryption model as login_config: AES-256-GCM ciphertext
-- in secondary_login_config_enc when RULESCAN_CREDENTIAL_KEY is configured,
-- plaintext in secondary_login_config otherwise. See backend/src/crypto.rs.
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS secondary_login_config JSONB;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS secondary_login_config_enc TEXT;
