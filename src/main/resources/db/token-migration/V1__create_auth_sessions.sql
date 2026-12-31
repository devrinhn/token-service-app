CREATE TABLE security.auth_sessions (
    id UUID PRIMARY KEY,
    family_id UUID NOT NULL REFERENCES security.auth_sessions (id),
    user_name VARCHAR(100) NOT NULL REFERENCES security.users (user_name),
    application_code VARCHAR(10) NOT NULL REFERENCES security.applications (code),
    refresh_hash VARCHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT ck_auth_sessions_expiration CHECK (expires_at > created_at)
);

CREATE INDEX ix_auth_sessions_family ON security.auth_sessions (family_id);
CREATE INDEX ix_auth_sessions_user ON security.auth_sessions (user_name);
CREATE INDEX ix_auth_sessions_application ON security.auth_sessions (application_code);
CREATE INDEX ix_auth_sessions_expiration ON security.auth_sessions (expires_at);
