-- Slice 2: feed entries, source documents with kind and origin, agent decisions, claims outside a run,
-- and versioned insert-only intel cards (A24).

-- Feed entries the Scout stored. The feed itself is outside the database.
CREATE TABLE IF NOT EXISTS feed_entries (
    entry_id     bigserial PRIMARY KEY,
    cve_id       text NOT NULL,
    feed         text NOT NULL,                -- seeded, kev, nvd, ...
    scenario     text,                         -- set only for a seeded scenario entry
    entry        jsonb NOT NULL,
    content_hash text NOT NULL,
    deep_look    boolean NOT NULL DEFAULT true,
    reason       text,
    first_seen   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cve_id, content_hash)
);
CREATE INDEX IF NOT EXISTS feed_entries_cve_idx ON feed_entries (cve_id);

CREATE OR REPLACE FUNCTION gz_notify_feed_entry() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('feed_entry', json_build_object('entry_id', NEW.entry_id, 'cve_id', NEW.cve_id)::text);
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS feed_entries_notify ON feed_entries;
CREATE TRIGGER feed_entries_notify AFTER INSERT ON feed_entries FOR EACH ROW EXECUTE FUNCTION gz_notify_feed_entry();

-- Source documents: kind of source, the feed entry they belong to, live or simulated (existing flag).
ALTER TABLE source_docs ADD COLUMN IF NOT EXISTS kind text;
ALTER TABLE source_docs ADD COLUMN IF NOT EXISTS entry_id bigint;
ALTER TABLE source_docs ADD COLUMN IF NOT EXISTS supersedes bigint;
ALTER TABLE source_docs ADD COLUMN IF NOT EXISTS read_at timestamptz;   -- set when the Librarian has read it
-- The same text may legitimately exist for two CVEs; uniqueness is per CVE and hash.
ALTER TABLE source_docs DROP CONSTRAINT IF EXISTS source_docs_sha256_key;
CREATE UNIQUE INDEX IF NOT EXISTS source_docs_cve_sha_idx ON source_docs (cve_id, sha256);

CREATE OR REPLACE FUNCTION gz_notify_source_doc() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('source_doc', json_build_object('doc_id', NEW.doc_id, 'cve_id', NEW.cve_id)::text);
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS source_docs_notify ON source_docs;
CREATE TRIGGER source_docs_notify AFTER INSERT ON source_docs FOR EACH ROW EXECUTE FUNCTION gz_notify_source_doc();

-- Claims and hallucinations may belong to work outside a run (the Scout's decisions, the card).
ALTER TABLE claims ALTER COLUMN run_id DROP NOT NULL;
ALTER TABLE claims ADD COLUMN IF NOT EXISTS prompt text;
ALTER TABLE claims ADD COLUMN IF NOT EXISTS claim_key text;
CREATE UNIQUE INDEX IF NOT EXISTS claims_key_idx ON claims (claim_key) WHERE claim_key IS NOT NULL;
ALTER TABLE hallucinations ALTER COLUMN run_id DROP NOT NULL;
ALTER TABLE hallucinations ADD COLUMN IF NOT EXISTS prompt text;
ALTER TABLE hallucinations ADD COLUMN IF NOT EXISTS planted boolean NOT NULL DEFAULT false;
ALTER TABLE hallucinations DROP CONSTRAINT IF EXISTS hallucinations_pkey;
ALTER TABLE hallucinations ADD PRIMARY KEY (claim_id);

-- One log of every agent decision, by rule or by model (spec 017 FR-010).
CREATE TABLE IF NOT EXISTS agent_decisions (
    decision_id  bigserial PRIMARY KEY,
    beat_id      bigint,
    run_id       bigint,
    agent        text NOT NULL,
    kind         text NOT NULL,                 -- D1 .. D12
    subject      jsonb NOT NULL,
    question     text,
    proof_ids    bigint[] NOT NULL DEFAULT '{}',
    decided_by   text NOT NULL CHECK (decided_by IN ('rule', 'jev', 'llm', 'pending')),
    model        text,
    answer       jsonb,
    probability  numeric(5,4),
    action       text NOT NULL,
    reason       text,
    claim_id     bigint,
    decision_key text,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS agent_decisions_key_idx ON agent_decisions (decision_key) WHERE decision_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS agent_decisions_run_idx ON agent_decisions (run_id);

CREATE OR REPLACE FUNCTION gz_notify_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('decision', json_build_object('decision_id', NEW.decision_id, 'run_id', NEW.run_id)::text);
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS agent_decisions_notify ON agent_decisions;
CREATE TRIGGER agent_decisions_notify AFTER INSERT ON agent_decisions FOR EACH ROW EXECUTE FUNCTION gz_notify_decision();

-- Versioned, insert-only intel cards (A24). The seed's per-run table is empty; replace it.
DROP VIEW IF EXISTS intel_cards_current;
DROP TABLE IF EXISTS intel_cards;
CREATE TABLE intel_cards (
    cve_id          text NOT NULL,
    version         integer NOT NULL,
    card            jsonb NOT NULL,
    field_claims    jsonb NOT NULL DEFAULT '{}',
    source_doc_ids  bigint[] NOT NULL DEFAULT '{}',
    changed_fields  text[] NOT NULL DEFAULT '{}',
    gaps            text[] NOT NULL DEFAULT '{}',
    conflicts       jsonb NOT NULL DEFAULT '[]',
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (cve_id, version)
);

-- Fixed form for comparing two cards: lists sorted, text trimmed.
CREATE OR REPLACE FUNCTION gz_card_norm(v jsonb) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE out jsonb; k text; x jsonb;
BEGIN
    IF v IS NULL THEN RETURN NULL; END IF;
    CASE jsonb_typeof(v)
    WHEN 'object' THEN
        out := '{}'::jsonb;
        FOR k, x IN SELECT * FROM jsonb_each(v) LOOP
            out := out || jsonb_build_object(k, gz_card_norm(x));
        END LOOP;
        RETURN out;
    WHEN 'array' THEN
        SELECT coalesce(jsonb_agg(e ORDER BY e::text), '[]'::jsonb) INTO out
          FROM (SELECT gz_card_norm(y) AS e FROM jsonb_array_elements(v) y) s;
        RETURN out;
    WHEN 'string' THEN
        RETURN to_jsonb(btrim(v #>> '{}'));
    ELSE
        RETURN v;
    END CASE;
END $$;

CREATE OR REPLACE FUNCTION gz_card_version() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE prev intel_cards%ROWTYPE; k text; changed text[] := '{}';
BEGIN
    SELECT * INTO prev FROM intel_cards WHERE cve_id = NEW.cve_id ORDER BY version DESC LIMIT 1;
    IF NOT FOUND THEN
        NEW.version := 1;
        SELECT coalesce(array_agg(key ORDER BY key), '{}') INTO NEW.changed_fields FROM jsonb_object_keys(NEW.card) key;
        RETURN NEW;
    END IF;
    IF gz_card_norm(prev.card) = gz_card_norm(NEW.card) AND prev.gaps = NEW.gaps THEN
        RETURN NULL;  -- unchanged card: no new version
    END IF;
    FOR k IN SELECT DISTINCT key FROM (SELECT jsonb_object_keys(NEW.card) AS key
                                       UNION SELECT jsonb_object_keys(prev.card)) s ORDER BY 1 LOOP
        IF gz_card_norm(NEW.card -> k) IS DISTINCT FROM gz_card_norm(prev.card -> k) THEN
            changed := changed || k;
        END IF;
    END LOOP;
    NEW.version := prev.version + 1;
    NEW.changed_fields := changed;
    RETURN NEW;
END $$;
CREATE TRIGGER intel_cards_version BEFORE INSERT ON intel_cards FOR EACH ROW EXECUTE FUNCTION gz_card_version();

CREATE OR REPLACE FUNCTION gz_card_insert_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'intel_cards is insert-only: % refused', TG_OP;
END $$;
CREATE TRIGGER intel_cards_insert_only BEFORE UPDATE OR DELETE ON intel_cards FOR EACH ROW EXECUTE FUNCTION gz_card_insert_only();

CREATE OR REPLACE FUNCTION gz_notify_card() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('intel_card', json_build_object('cve_id', NEW.cve_id, 'version', NEW.version,
                                                      'changed_fields', NEW.changed_fields)::text);
    RETURN NEW;
END $$;
CREATE TRIGGER intel_cards_notify AFTER INSERT ON intel_cards FOR EACH ROW EXECUTE FUNCTION gz_notify_card();

CREATE VIEW intel_cards_current AS
    SELECT DISTINCT ON (cve_id) * FROM intel_cards ORDER BY cve_id, version DESC;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO gz_reader;
