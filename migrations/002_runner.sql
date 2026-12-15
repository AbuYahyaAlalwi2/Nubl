CREATE TABLE IF NOT EXISTS runner_artifacts (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id),
    artifact_type TEXT NOT NULL
        CHECK (artifact_type IN ('source', 'derived', 'report', 'screenshot')),
    source_sha256 TEXT NOT NULL
        CHECK (length(source_sha256) = 64 AND source_sha256 NOT GLOB '*[^a-f0-9]*'),
    artifact_sha256 TEXT NOT NULL
        CHECK (length(artifact_sha256) = 64 AND artifact_sha256 NOT GLOB '*[^a-f0-9]*'),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runner_artifacts_evidence
    ON runner_artifacts(evidence_id, created_at DESC);

CREATE TRIGGER IF NOT EXISTS runner_artifacts_no_update
BEFORE UPDATE ON runner_artifacts
BEGIN
    SELECT RAISE(ABORT, 'runner_artifacts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS runner_artifacts_no_delete
BEFORE DELETE ON runner_artifacts
BEGIN
    SELECT RAISE(ABORT, 'runner_artifacts is append-only');
END;
