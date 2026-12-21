-- Slice 1: seed marker, run bookkeeping, read rights on every new table.
CREATE TABLE IF NOT EXISTS gz_seed_state (
    id smallint PRIMARY KEY,
    done boolean NOT NULL DEFAULT false,
    at timestamptz
);

ALTER TABLE runs ADD COLUMN IF NOT EXISTS trigger jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS failed_step text;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS search_backend text;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS mode_note text;

-- run_events: allow the event kinds the later slices emit.
ALTER TABLE run_events DROP CONSTRAINT IF EXISTS run_events_kind_check;
ALTER TABLE run_events ADD CONSTRAINT run_events_kind_check CHECK (kind = ANY (ARRAY[
    'message','claim','verdict','grade','hit','score','node','decision','error','backend','card']));

GRANT SELECT ON ALL TABLES IN SCHEMA public TO gz_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO gz_reader;
