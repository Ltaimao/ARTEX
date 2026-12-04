-- First-verification sessions (P1 B1): one independent verification per
-- finding, stored apart from the retest table. The verdict vocabularies
-- differ on purpose and must never be confused:
--   verification: verified / not_reproduced / inconclusive
--   retest:       reproduced / fixed / inconclusive
-- verification_status (five values on findings) is the machine state both
-- write into; findings.status (human disposition) is only moved by
-- FinishFindingVerification from pending.
CREATE TABLE IF NOT EXISTS finding_verifications (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    conversation_id BIGINT UNIQUE REFERENCES conversations(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','stopped')),
    verdict TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','verified','not_reproduced','inconclusive')),
    notes TEXT NOT NULL DEFAULT '',
    snapshot JSONB NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_finding_verifications_history ON finding_verifications(finding_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_verifications_active ON finding_verifications(finding_id)
    WHERE status IN ('pending','running');

-- Deleting a conversation keeps the verification record while releasing any unfinished verification occupancy.
CREATE OR REPLACE FUNCTION stop_deleted_conversation_verification() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE finding_verifications SET status='stopped', error='verification session deleted', finished_at=now()
    WHERE conversation_id=OLD.id AND status IN ('pending','running');
    RETURN OLD;
END;
$$;
DROP TRIGGER IF EXISTS trg_conversation_verification_delete ON conversations;
CREATE TRIGGER trg_conversation_verification_delete BEFORE DELETE ON conversations
    FOR EACH ROW EXECUTE FUNCTION stop_deleted_conversation_verification();
