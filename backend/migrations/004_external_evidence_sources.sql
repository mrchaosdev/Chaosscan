CREATE TABLE IF NOT EXISTS scan_external_evidence_sources (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    tool_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    file_name TEXT,
    submitted_finding_count INTEGER NOT NULL DEFAULT 0,
    inserted_finding_count INTEGER NOT NULL DEFAULT 0,
    warning_count INTEGER NOT NULL DEFAULT 0,
    warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scan_external_evidence_findings (
    source_id UUID NOT NULL REFERENCES scan_external_evidence_sources(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES scan_findings(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, finding_id)
);

CREATE INDEX IF NOT EXISTS scan_external_evidence_sources_scan_created_idx
    ON scan_external_evidence_sources(scan_id, created_at DESC);

CREATE INDEX IF NOT EXISTS scan_external_evidence_findings_finding_idx
    ON scan_external_evidence_findings(finding_id);
