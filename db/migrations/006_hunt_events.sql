-- the Hunter's own event kinds: the drafted rule, the search with its backend, and a contradiction
ALTER TABLE run_events DROP CONSTRAINT IF EXISTS run_events_kind_check;
ALTER TABLE run_events ADD CONSTRAINT run_events_kind_check CHECK (kind = ANY (ARRAY['message','claim','verdict','grade',
  'hit','score','node','decision','error','backend','card','rule','search','contradiction']));
