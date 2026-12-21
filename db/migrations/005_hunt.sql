-- Slice 4: detection rules drafted from a card's indicators belong to a CVE, not yet to a campaign.
ALTER TABLE rules ALTER COLUMN campaign_id DROP NOT NULL;
ALTER TABLE rules ADD COLUMN IF NOT EXISTS cve_id text;
ALTER TABLE rules ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'draft';
GRANT SELECT ON rules, hunt_hits TO gz_reader;
