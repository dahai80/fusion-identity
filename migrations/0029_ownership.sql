-- Issue #137 (settlement P5): ownership domain — tenant-subject-resource
-- authority moved from factory-ai. Three tables mirror the factory-ai
-- semantics: the epoch floor is INDEPENDENT of the resource row (a purged
-- resource row must never rewind the floor), and declarations are an
-- append-only audit log. No FK to tenants: ownership outlives tenant rows.

CREATE TABLE IF NOT EXISTS ownership_resources (
    resource_ref  TEXT PRIMARY KEY,
    resource_type TEXT NOT NULL,
    owner_tenant  TEXT NOT NULL,
    epoch         BIGINT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ownership_epoch_floor (
    resource_ref TEXT PRIMARY KEY,
    floor_epoch  BIGINT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ownership_declarations (
    declaration_id BIGSERIAL PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    resource_type  TEXT NOT NULL,
    resource_ref   TEXT NOT NULL,
    epoch          BIGINT NOT NULL,
    declared_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ownership_declarations_ref
    ON ownership_declarations(resource_ref, epoch);
