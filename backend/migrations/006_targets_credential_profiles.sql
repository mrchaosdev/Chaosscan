CREATE TABLE IF NOT EXISTS credential_profiles (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    engagement_id UUID REFERENCES engagements(id) ON DELETE SET NULL,
    secrets_enc TEXT NOT NULL,
    header_names JSONB NOT NULL DEFAULT '[]'::jsonb,
    login_url TEXT,
    login_username TEXT,
    secondary_login_username TEXT,
    last_validated_at TIMESTAMPTZ,
    last_validation_ok BOOLEAN,
    last_validation_message TEXT,
    last_validation_target TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS credential_profiles_engagement_idx
    ON credential_profiles(engagement_id);

CREATE TABLE IF NOT EXISTS targets (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
    engine TEXT NOT NULL DEFAULT 'rulescan',
    max_pages INTEGER NOT NULL DEFAULT 50,
    active_checks BOOLEAN NOT NULL DEFAULT FALSE,
    credential_profile_id UUID REFERENCES credential_profiles(id) ON DELETE SET NULL,
    notes TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS targets_engagement_base_url_idx
    ON targets(engagement_id, lower(base_url));
CREATE INDEX IF NOT EXISTS targets_credential_profile_idx
    ON targets(credential_profile_id);

ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS target_id UUID
    REFERENCES targets(id) ON DELETE SET NULL;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS credential_profile_id UUID
    REFERENCES credential_profiles(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS scan_runs_target_created_idx
    ON scan_runs(target_id, created_at DESC);
