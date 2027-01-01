# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder

ARG TARGETARCH
ARG BUILDARCH
WORKDIR /build

RUN set -eux; \
    if [ "$TARGETARCH" = "arm64" ] && [ "$BUILDARCH" != "arm64" ]; then \
        apt-get update && apt-get install -y --no-install-recommends \
            gcc-aarch64-linux-gnu libc6-dev-arm64-cross && \
        rm -rf /var/lib/apt/lists/*; \
        rustup target add aarch64-unknown-linux-gnu; \
    elif [ "$TARGETARCH" = "amd64" ] && [ "$BUILDARCH" != "amd64" ]; then \
        apt-get update && apt-get install -y --no-install-recommends \
            gcc-x86-64-linux-gnu libc6-dev-amd64-cross && \
        rm -rf /var/lib/apt/lists/*; \
        rustup target add x86_64-unknown-linux-gnu; \
    fi

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN --mount=type=cache,id=cargo-registry-${TARGETARCH},sharing=locked,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-git-${TARGETARCH},sharing=locked,target=/usr/local/cargo/git \
    --mount=type=cache,id=cargo-target-${TARGETARCH},sharing=locked,target=/build/target \
    set -eux; \
    if [ "$TARGETARCH" = "arm64" ] && [ "$BUILDARCH" != "arm64" ]; then \
        export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
        export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar; \
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
        cargo build --release --locked --target aarch64-unknown-linux-gnu; \
        cp target/aarch64-unknown-linux-gnu/release/fnvault /fnvault-bin; \
    elif [ "$TARGETARCH" = "amd64" ] && [ "$BUILDARCH" != "amd64" ]; then \
        export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
        export AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar; \
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
        cargo build --release --locked --target x86_64-unknown-linux-gnu; \
        cp target/x86_64-unknown-linux-gnu/release/fnvault /fnvault-bin; \
    else \
        cargo build --release --locked; \
        cp target/release/fnvault /fnvault-bin; \
    fi

FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="FnVault" \
      org.opencontainers.image.description="Encrypted, deduplicating, multi-cloud incremental backup engine with read-only virtual WebDAV gateway" \
      org.opencontainers.image.source="https://github.com/pexeer/FnVault"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates tzdata curl && \
    rm -rf /var/lib/apt/lists/*

ENV TZ=Asia/Shanghai \
    RUST_LOG=info \
    FNVAULT_CONFIG=/data/config.toml \
    FNVAULT_UI_ADDR=0.0.0.0:8090 \
    FNVAULT_WEBDAV_ADDR=127.0.0.1:5246 \
    FNVAULT_SOURCE_ROOT=/users

COPY --from=builder /fnvault-bin /usr/local/bin/fnvault

EXPOSE 8090 5246

ENTRYPOINT ["fnvault"]
CMD ["daemon"]
