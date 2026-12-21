-- Model client: a spent budget is its own stop reason; each call names its scenario and prompt version.
ALTER TABLE llm_calls DROP CONSTRAINT IF EXISTS llm_calls_stop_reason_check;
ALTER TABLE llm_calls ADD CONSTRAINT llm_calls_stop_reason_check CHECK (stop_reason = ANY (ARRAY[
    'end_turn','refusal','error','offline_miss','budget']));
ALTER TABLE llm_calls ADD COLUMN IF NOT EXISTS scenario text;
ALTER TABLE llm_calls ADD COLUMN IF NOT EXISTS agent text;
ALTER TABLE llm_calls ADD COLUMN IF NOT EXISTS prompt_version text;
