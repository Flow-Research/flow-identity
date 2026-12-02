# Multi-stage hardened Rust build for Flow Identity Issuer
FROM rust:1-bookworm AS builder
WORKDIR /build
COPY issuer/Cargo.toml issuer/Cargo.lock* ./
COPY issuer/migrations ./migrations
COPY issuer/src ./src
RUN cargo build --release --bin flow-identity-issuer --bin seed-keycloak-users

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10002 flowissuer \
    && useradd --uid 10002 --gid 10002 --no-create-home --shell /usr/sbin/nologin flowissuer
COPY --from=builder /build/target/release/flow-identity-issuer /usr/local/bin/flow-identity-issuer
COPY --from=builder /build/target/release/seed-keycloak-users /usr/local/bin/seed-keycloak-users
USER 10002:10002
EXPOSE 18080
ENTRYPOINT ["/usr/local/bin/flow-identity-issuer"]
