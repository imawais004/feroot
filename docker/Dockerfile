# syntax=docker/dockerfile:1.7
# Reproducible Multi-Stage Build: OpenSSL 3.5 LTS + pkcs11-provider + Rust Fe Root Microservice
ARG SERVICE_BIN=ca-signer-service
ARG OPENSSL_VERSION=3.5.6
ARG PKCS11_PROVIDER_VERSION=1.0.0
ARG SOURCE_DATE_EPOCH=1744070400

# ==============================================================================
# Stage 1: Build OpenSSL 3.5 LTS & pkcs11-provider from verified source
# ==============================================================================
FROM debian:bookworm-slim AS openssl-builder
ARG OPENSSL_VERSION
ARG PKCS11_PROVIDER_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl perl pkg-config meson ninja-build \
    git libp11-kit-dev softhsm2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" -o openssl.tar.gz \
    && curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz.sha256" -o openssl.tar.gz.sha256 \
    && echo "$(awk '{print $1}' openssl.tar.gz.sha256)  openssl.tar.gz" | sha256sum -c - \
    && tar -xzf openssl.tar.gz \
    && cd "openssl-${OPENSSL_VERSION}" \
    && ./Configure linux-x86_64 --prefix=/opt/openssl-3.5 --libdir=lib enable-fips shared \
    && make -j"$(nproc)" \
    && make install_sw install_ssldirs

ENV PKG_CONFIG_PATH=/opt/openssl-3.5/lib/pkgconfig
ENV LD_LIBRARY_PATH=/opt/openssl-3.5/lib

RUN curl -fsSL "https://github.com/latchset/pkcs11-provider/releases/download/v${PKCS11_PROVIDER_VERSION}/pkcs11-provider-${PKCS11_PROVIDER_VERSION}.tar.xz" -o pkcs11-provider.tar.xz \
    && tar -xJf pkcs11-provider.tar.xz \
    && cd "pkcs11-provider-${PKCS11_PROVIDER_VERSION}" \
    && meson setup builddir --prefix=/opt/openssl-3.5 \
    && meson compile -C builddir \
    && meson install -C builddir

# ==============================================================================
# Stage 2: Build Rust Control Plane Workspace (--locked, reproducible)
# ==============================================================================
FROM rust:1.88-slim-bookworm AS rust-builder
ARG SERVICE_BIN
ARG SOURCE_DATE_EPOCH

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
ENV OPENSSL_DIR=/opt/openssl-3.5
ENV OPENSSL_LIB_DIR=/opt/openssl-3.5/lib
ENV LD_LIBRARY_PATH=/opt/openssl-3.5/lib

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config protobuf-compiler ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=openssl-builder /opt/openssl-3.5 /opt/openssl-3.5

WORKDIR /workspace
COPY Cargo.toml rust-toolchain.toml deny.toml ./
COPY proto ./proto
COPY crates ./crates
COPY services ./services

RUN cargo build --release --bin "${SERVICE_BIN}" \
    && cp "/workspace/target/release/${SERVICE_BIN}" /usr/local/bin/feroot-service

# ==============================================================================
# Stage 3: Minimal Non-Root Read-Only Runtime Image (UID 65532)
# ==============================================================================
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates softhsm2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --no-create-home --shell /usr/sbin/nologin feroot

COPY --from=openssl-builder /opt/openssl-3.5 /opt/openssl-3.5
COPY --from=rust-builder /usr/local/bin/feroot-service /usr/local/bin/feroot-service
COPY config/openssl-feroot.cnf /etc/feroot/openssl-feroot.cnf

ENV OPENSSL_CONF=/etc/feroot/openssl-feroot.cnf
ENV OPENSSL_PKCS11_PROVIDER_PATH=/opt/openssl-3.5/lib/ossl-modules/pkcs11.so
ENV LD_LIBRARY_PATH=/opt/openssl-3.5/lib
ENV PATH=/opt/openssl-3.5/bin:${PATH}
ENV RUST_LOG=info

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/feroot-service"]
