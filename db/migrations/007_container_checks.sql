-- Each app container checks itself at start: does it hold or mount the answer key? (constitution; CLAUDE.md
-- "No agent container may contain or mount the answer key. The health check proves this on every start.")
CREATE TABLE IF NOT EXISTS container_checks (
    container   text PRIMARY KEY,
    service     text NOT NULL,
    key_present boolean NOT NULL,
    detail      text,
    checked_at  timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON container_checks TO gz_reader;
