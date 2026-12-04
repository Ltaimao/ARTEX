-- Attack chains (P1 B4): finding_cases is the container, finding_case_members
-- is the ordered chain (position + link_note per step). A case belongs to
-- exactly one task; a member finding must belong to the same task (enforced
-- in Go, not by a cross-table FK) and must be chain-eligible at add time:
-- status='confirmed' or verification_status='verified' (a finding flipped
-- to false_positive later is filtered again at render time, never silently
-- kept in a chain presentation).
-- version is the optimistic lock: every member mutation checks the caller's
-- expected version and bumps it, so two operators cannot interleave writes.
CREATE TABLE IF NOT EXISTS finding_cases (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    version INT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_cases_task ON finding_cases(task_id, id);

CREATE TABLE IF NOT EXISTS finding_case_members (
    id BIGSERIAL PRIMARY KEY,
    case_id BIGINT NOT NULL REFERENCES finding_cases(id) ON DELETE CASCADE,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    position INT NOT NULL CHECK (position >= 1),
    link_note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (case_id, position),
    UNIQUE (case_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_case_members_case ON finding_case_members(case_id, position);
CREATE INDEX IF NOT EXISTS idx_finding_case_members_finding ON finding_case_members(finding_id);
