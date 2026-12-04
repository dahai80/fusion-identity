-- gateway#779 phases 2+3: per-user token economy.
-- personal_tokens: single-active PAT per user (rotation revokes the old
-- token in code). quota_unlimited: whitelist flag (unlimited daily budget,
-- gateway MaaS access). Balance stays tenant-level (balance_ledger) — a
-- consumer user maps 1:1 to their personal tenant.
ALTER TABLE users ADD COLUMN IF NOT EXISTS quota_unlimited BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS personal_tokens (
    token_id     TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked      BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_personal_tokens_user ON personal_tokens(user_id);
