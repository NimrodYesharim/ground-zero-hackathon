-- What the Scout is doing right now, written by the Scout (one way: nothing reads it back into the Scout).
CREATE TABLE IF NOT EXISTS scout_status (
    id          int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    state       text NOT NULL,              -- reading feeds | crawling | revisiting | waiting
    doing       text NOT NULL,
    cve_id      text,
    url         text,
    next_feed   timestamptz,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON scout_status TO gz_reader;
