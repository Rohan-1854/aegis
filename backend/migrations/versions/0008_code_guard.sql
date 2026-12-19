CREATE TABLE @schema@.code_guard_repos (
    id varchar(36) PRIMARY KEY,
    user_id varchar(36) NOT NULL REFERENCES @schema@.users(id) ON DELETE CASCADE,
    full_name varchar(200) NOT NULL,
    repo_id bigint NULL,
    owner_id bigint NULL,
    challenge_digest varchar(64) NOT NULL,
    challenge_expires_at timestamptz NOT NULL,
    state varchar(12) NOT NULL,
    verified_at timestamptz NULL,
    verification_expires_at timestamptz NULL,
    last_proved_at timestamptz NULL,
    last_authorized_sha varchar(40) NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT code_guard_repo_state CHECK (state IN ('pending','verified','unavailable','lost','expired')),
    CONSTRAINT code_guard_repo_id_positive CHECK (repo_id IS NULL OR repo_id > 0),
    CONSTRAINT code_guard_owner_id_positive CHECK (owner_id IS NULL OR owner_id > 0),
    CONSTRAINT code_guard_repo_verified_fields CHECK (
        state NOT IN ('verified','unavailable','lost','expired') OR
        (repo_id IS NOT NULL AND owner_id IS NOT NULL AND verified_at IS NOT NULL
         AND verification_expires_at IS NOT NULL AND last_proved_at IS NOT NULL
         AND last_authorized_sha IS NOT NULL)
    ),
    CONSTRAINT uq_code_guard_repos_id_user UNIQUE (id,user_id),
    CONSTRAINT uq_code_guard_repos_user_name UNIQUE (user_id,full_name),
    CONSTRAINT uq_code_guard_repos_user_repo UNIQUE (user_id,repo_id)
);
CREATE INDEX ix_code_guard_repos_user_state ON @schema@.code_guard_repos(user_id,state);

CREATE TABLE @schema@.code_guard_reports (
    id varchar(36) PRIMARY KEY,
    integration_id varchar(36) NOT NULL,
    user_id varchar(36) NOT NULL REFERENCES @schema@.users(id) ON DELETE CASCADE,
    commit_sha varchar(40) NOT NULL,
    complete boolean NOT NULL,
    result jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT fk_code_guard_reports_repo_user FOREIGN KEY (integration_id,user_id)
        REFERENCES @schema@.code_guard_repos(id,user_id) ON DELETE CASCADE
);
CREATE INDEX ix_code_guard_reports_repo_created ON @schema@.code_guard_reports(integration_id,created_at);
CREATE INDEX ix_code_guard_reports_user_created ON @schema@.code_guard_reports(user_id,created_at);

ALTER TABLE @schema@.code_guard_repos ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.code_guard_repos FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.code_guard_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.code_guard_reports FORCE ROW LEVEL SECURITY;

GRANT SELECT,INSERT,DELETE ON @schema@.code_guard_repos TO aegis_api;
GRANT UPDATE(full_name,repo_id,owner_id,challenge_digest,challenge_expires_at,state,verified_at,
             verification_expires_at,last_proved_at,last_authorized_sha,updated_at)
    ON @schema@.code_guard_repos TO aegis_api;
CREATE POLICY code_guard_repo_owner ON @schema@.code_guard_repos TO aegis_api
    USING (user_id = @schema@.aegis_identity())
    WITH CHECK (user_id = @schema@.aegis_identity());

GRANT SELECT,INSERT,DELETE ON @schema@.code_guard_reports TO aegis_api;
CREATE POLICY code_guard_report_owner ON @schema@.code_guard_reports TO aegis_api
    USING (user_id = @schema@.aegis_identity())
    WITH CHECK (user_id = @schema@.aegis_identity());
