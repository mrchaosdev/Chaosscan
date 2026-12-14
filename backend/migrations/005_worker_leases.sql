ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS worker_id TEXT;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS scan_runs_running_heartbeat_idx
    ON scan_runs(heartbeat_at)
    WHERE status = 'running';
