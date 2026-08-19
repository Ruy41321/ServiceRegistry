-- Registry of service endpoints.
--
-- The primary key is (key, environment) so the same logical service can have a
-- production and a staging address without inventing separate slugs.
CREATE TABLE services (
    key          TEXT    NOT NULL,
    environment  TEXT    NOT NULL,
    display_name TEXT    NOT NULL,
    base_url     TEXT    NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (key, environment)
);

CREATE INDEX idx_services_enabled ON services (enabled);
