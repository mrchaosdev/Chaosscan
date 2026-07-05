CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engagements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_name TEXT NOT NULL,
    engagement_name TEXT NOT NULL,
    authorized_by TEXT,
    scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID REFERENCES targets(id) ON DELETE SET NULL,
    target_url TEXT NOT NULL,
    created_by TEXT,
    engagement_id UUID REFERENCES engagements(id) ON DELETE SET NULL,
    customer_name TEXT,
    engagement_name TEXT,
    authorized_by TEXT,
    scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'queued',
    scan_engine TEXT NOT NULL DEFAULT 'rulescan',
    active_checks BOOLEAN NOT NULL DEFAULT false,
    max_pages INTEGER NOT NULL DEFAULT 20,
    authorized BOOLEAN NOT NULL DEFAULT false,
    custom_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    login_config JSONB,
    progress_percent INTEGER NOT NULL DEFAULT 0,
    progress_phase TEXT NOT NULL DEFAULT 'queued',
    pages_seen INTEGER NOT NULL DEFAULT 0,
    estimated_total_pages INTEGER NOT NULL DEFAULT 0,
    progress_message TEXT,
    last_progress_at TIMESTAMPTZ,
    finding_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    pages JSONB NOT NULL DEFAULT '[]'::jsonb,
    queued_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scan_pages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    status INTEGER NOT NULL,
    title TEXT NOT NULL,
    links INTEGER NOT NULL DEFAULT 0,
    forms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    url TEXT NOT NULL,
    parameter TEXT,
    location TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    reference_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    workflow_status TEXT NOT NULL DEFAULT 'new',
    assignee TEXT,
    remediation_notes TEXT,
    fixed_at TIMESTAMPTZ,
    retest_status TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    actor TEXT,
    action TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_targets_project_id ON targets(project_id);
CREATE INDEX IF NOT EXISTS idx_scan_runs_target_id ON scan_runs(target_id);
CREATE INDEX IF NOT EXISTS idx_scan_runs_engagement_id ON scan_runs(engagement_id);
CREATE INDEX IF NOT EXISTS idx_engagements_created_at ON engagements(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_pages_scan_id ON scan_pages(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_severity ON scan_findings(severity);
CREATE INDEX IF NOT EXISTS idx_audit_events_scan_id ON audit_events(scan_id);
