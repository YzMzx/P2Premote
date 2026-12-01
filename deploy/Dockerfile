# syntax=docker/dockerfile:1.7

FROM rust:1-slim-bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates/p2p-proto/Cargo.toml crates/p2p-proto/Cargo.toml
COPY crates/p2p-server/Cargo.toml crates/p2p-server/Cargo.toml
COPY crates/p2p-core/Cargo.toml crates/p2p-core/Cargo.toml
COPY crates/p2p-media/Cargo.toml crates/p2p-media/Cargo.toml
COPY crates/p2p-cli/Cargo.toml crates/p2p-cli/Cargo.toml
COPY crates/p2p-desktop/Cargo.toml crates/p2p-desktop/Cargo.toml
COPY crates ./crates

RUN cargo build --release --locked -p p2p-server -p p2p-cli

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin p2premote \
    && mkdir -p /var/lib/p2premote/certs \
    && chown -R p2premote:p2premote /var/lib/p2premote

COPY --from=builder /src/target/release/p2p-server /usr/local/bin/p2p-server
COPY --from=builder /src/target/release/p2p-cli /usr/local/bin/p2p-cli
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/p2p-server /usr/local/bin/p2p-cli /usr/local/bin/docker-entrypoint.sh

USER p2premote
ENV RUST_LOG=info \
    P2P_SIGNAL_BIND=0.0.0.0:7000 \
    P2P_PROBE_BIND=0.0.0.0:7001 \
    P2P_RELAY_UDP_BIND=0.0.0.0:7002 \
    P2P_RELAY_TCP_BIND=0.0.0.0:7003 \
    P2P_CERT_DIR=/var/lib/p2premote/certs

EXPOSE 7000/tcp 7001/udp 7002/udp 7003/tcp
VOLUME ["/var/lib/p2premote/certs"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
