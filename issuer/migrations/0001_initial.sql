-- Flow Research Portable Identity Issuer V1 Schema

CREATE TABLE portable_subjects (
    id              UUID PRIMARY KEY,
    subject_type    TEXT NOT NULL CHECK (subject_type IN ('human', 'agent', 'space')),
    status          TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'suspended', 'merged', 'deleted')),
    merged_into_id  UUID REFERENCES portable_subjects(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((status = 'merged') = (merged_into_id IS NOT NULL))
);

CREATE TABLE identity_bindings (
    id               UUID PRIMARY KEY,
    subject_id       UUID NOT NULL REFERENCES portable_subjects(id),
    provider         TEXT NOT NULL CHECK (provider IN (
                         'keycloak', 'google', 'github', 'passkey',
                         'privy', 'metamask', 'sso', 'did', 'local-key'
                     )),
    provider_issuer  TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    proof_status     TEXT NOT NULL CHECK (proof_status IN ('pending', 'verified', 'revoked')),
    metadata_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    verified_at      TIMESTAMPTZ,
    revoked_at       TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX uq_active_binding
    ON identity_bindings (provider, provider_issuer, external_subject)
    WHERE proof_status = 'verified';
CREATE INDEX idx_bindings_subject ON identity_bindings (subject_id, proof_status);

CREATE TABLE subject_public_keys (
    kid              TEXT PRIMARY KEY,
    subject_id       UUID NOT NULL REFERENCES portable_subjects(id),
    binding_id       UUID NOT NULL REFERENCES identity_bindings(id),
    alg              TEXT NOT NULL,
    public_jwk       JSONB NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at       TIMESTAMPTZ
);

CREATE TABLE delegations (
    id               UUID PRIMARY KEY,
    from_subject_id  UUID NOT NULL REFERENCES portable_subjects(id),
    to_subject_id    UUID NOT NULL REFERENCES portable_subjects(id),
    space_id         UUID REFERENCES portable_subjects(id),
    audience         TEXT NOT NULL,
    scopes           TEXT[] NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'revoked', 'expired')),
    expires_at       TIMESTAMPTZ,
    revoked_at       TIMESTAMPTZ,
    revoked_by_id    UUID REFERENCES portable_subjects(id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (from_subject_id <> to_subject_id),
    CHECK (cardinality(scopes) > 0)
);
CREATE INDEX idx_delegations_to_active
    ON delegations (to_subject_id, status) WHERE status = 'active';
CREATE INDEX idx_delegations_from ON delegations (from_subject_id, status);

CREATE TABLE subject_aliases (
    id               UUID PRIMARY KEY,
    subject_id       UUID NOT NULL REFERENCES portable_subjects(id),
    relying_party    TEXT NOT NULL,
    pairwise_subject TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (subject_id, relying_party),
    UNIQUE (relying_party, pairwise_subject)
);

CREATE TABLE subject_merges (
    id                UUID PRIMARY KEY,
    source_subject_id UUID NOT NULL UNIQUE REFERENCES portable_subjects(id),
    target_subject_id UUID NOT NULL REFERENCES portable_subjects(id),
    merge_reason      TEXT NOT NULL,
    proof_evidence    JSONB NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE credential_attestations (
    id                UUID PRIMARY KEY,
    issuer_subject_id UUID NOT NULL REFERENCES portable_subjects(id),
    subject_id        UUID NOT NULL REFERENCES portable_subjects(id),
    attestation_type  TEXT NOT NULL,
    claims_json       JSONB NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'revoked', 'superseded')),
    superseded_by_id  UUID REFERENCES credential_attestations(id),
    issued_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at        TIMESTAMPTZ
);
CREATE INDEX idx_attestations_subject
    ON credential_attestations (subject_id, attestation_type, status);

CREATE TABLE signing_keys (
    kid                   TEXT PRIMARY KEY,
    alg                   TEXT NOT NULL,
    public_jwk            JSONB NOT NULL,
    encrypted_private_key BYTEA NOT NULL,
    encryption_nonce      BYTEA NOT NULL,
    kek_id                TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('staged', 'active', 'retiring', 'retired')),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at          TIMESTAMPTZ,
    retired_at            TIMESTAMPTZ
);
CREATE UNIQUE INDEX uq_single_active_signing_key
    ON signing_keys (alg) WHERE status = 'active';

CREATE TABLE assertion_replay_cache (
    jti        TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_replay_expires ON assertion_replay_cache (expires_at);

CREATE TABLE identity_audit_events (
    id                UUID PRIMARY KEY,
    event_type        TEXT NOT NULL,
    actor_subject_id  UUID REFERENCES portable_subjects(id),
    target_subject_id UUID REFERENCES portable_subjects(id),
    resource_id       TEXT,
    details_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_target ON identity_audit_events (target_subject_id, created_at DESC);
