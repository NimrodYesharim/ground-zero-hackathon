-- Slice 3: grades per device, CVE and run (never overwritten), heartbeat beats and the work queue.

CREATE TABLE IF NOT EXISTS grades (
    run_id       bigint NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    device_id    text   NOT NULL,
    cve_id       text   NOT NULL,
    grade        text   NOT NULL CHECK (grade IN ('confirmed','likely','mitigated','unknown','not_affected')),
    variant      text   NOT NULL,                 -- fingerprint hash (A25)
    decided_by   text   NOT NULL CHECK (decided_by IN ('rule','model','pending')),
    reason       text   NOT NULL,
    rule_trace   jsonb  NOT NULL DEFAULT '[]',
    proof_ids    bigint[] NOT NULL DEFAULT '{}',
    claim_ids    bigint[] NOT NULL DEFAULT '{}',
    collect      text,                            -- collection request when a fact was not collected
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, device_id, cve_id)
);
CREATE INDEX IF NOT EXISTS grades_cve ON grades (cve_id, run_id);

ALTER TABLE runs ADD COLUMN IF NOT EXISTS device_count  integer;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS variant_count integer;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS model_variants integer;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS beat_id bigint;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS prev_grade text;

CREATE TABLE IF NOT EXISTS beats (
    beat_id    bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    autonomy   boolean NOT NULL,
    saw        jsonb NOT NULL DEFAULT '{}',
    queued     jsonb NOT NULL DEFAULT '[]',
    started    jsonb NOT NULL DEFAULT '[]',
    note       text NOT NULL
);

CREATE TABLE IF NOT EXISTS work_queue (
    item_id    bigserial PRIMARY KEY,
    kind       text NOT NULL CHECK (kind IN ('triage','intel','run')),
    cve_id     text NOT NULL,
    trigger    jsonb NOT NULL DEFAULT '{}',
    trigger_key text NOT NULL,
    status     text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed','skipped')),
    beat_id    bigint,
    run_id     bigint,
    note       text,
    created_at timestamptz NOT NULL DEFAULT now(),
    done_at    timestamptz,
    UNIQUE (kind, cve_id, trigger_key)
);

CREATE OR REPLACE FUNCTION gz_notify_beat() RETURNS trigger AS $$
BEGIN
  PERFORM pg_notify('beat', json_build_object('beat_id', NEW.beat_id)::text);
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS beats_notify ON beats;
CREATE TRIGGER beats_notify AFTER INSERT ON beats FOR EACH ROW EXECUTE FUNCTION gz_notify_beat();

GRANT SELECT ON grades, beats, work_queue TO gz_reader;
