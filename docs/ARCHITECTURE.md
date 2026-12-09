# Fe Root (Iron Root) — Quantum-Resistant Public Key Infrastructure Architecture & Operations Guide

## 1. Architectural Overview
**Fe Root** (Iron Root) is a microservices-based, Twelve-Factor compliant Quantum-Resistant Public Key Infrastructure combining **OpenSSL 3.5 LTS** (native NIST FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, and `pkcs11-provider`) with a memory-safe **Rust** control plane.

### Workspace Layout
- `crates/feroot-config`: Strict Twelve-Factor (Factor III) environment configuration validator.
- `crates/feroot-proto`: Tonic gRPC / Protobuf internal contracts (`ca.proto`, `breakglass.proto`).
- `crates/feroot-crypto-engine`: Isolated RAII OpenSSL 3.5 C FFI boundary (`ffi`), Pure & Hybrid X.509 profiles (`profiles`, `composite`, `catalyst`, `x509_builder`), AES-256-GCM envelope encryption (`envelope`), and TLS 1.3 hybrid key-exchange builder (`tls`).
- `crates/feroot-hsm-pkcs11`: Dual-Mode PKCS #11 HSM abstraction (`Pkcs11Native` v3.2 + `Pkcs11KekWrapped` v2.40 + dev-gated `SoftwareHsmFallback`).
- `crates/feroot-zk-auth`: Zero-Knowledge Administrative Authentication via **OPAQUE (RFC 9807) + Argon2id** (`opaque-ke = "4.0"`) and mTLS-thumbprint-bound RBAC tokens.
- `crates/feroot-breakglass-mpc`: Mandatory Break-Glass protocol utilizing **FROST $t$-of-$n$ Trustless DKG & Threshold Signatures** (`frost-ed25519`) and **Verifiable Secret Sharing** (`GF(256)` Shamir + SHA3-256 commitments) for HSM Recovery KEK unseal.
- `crates/feroot-storage`: AES-256-GCM envelope-encrypted PostgreSQL 16+ & in-memory repositories with an append-only SHA3-256 hash-chained audit trail.
- `services/ca-signer-service`: Stateless gRPC Certificate Authority & Break-Glass executor.
- `services/ra-api-service`: Stateless REST Registration Authority & Zero-Knowledge Admin Auth gateway.
- `services/validation-service`: Stateless OCSP (RFC 6960) & CRL (RFC 5280) responder.
- `services/breakglass-mpc-cli`: Factor XII operator CLI for DKG ceremonies, threshold Break-Glass signing, VSS recovery, and OPAQUE admin registration.

## 2. Memory Safety & Cryptographic Isolation
- `#![forbid(unsafe_code)]` is enforced across the entire Cargo workspace except inside `crates/feroot-crypto-engine/src/ffi/mod.rs`.
- All DEKs, OPAQUE seeds, session keys, and recovered VSS secrets implement `zeroize::ZeroizeOnDrop` and `secrecy::SecretBox`.
- OpenSSL's locked secure heap (`CRYPTO_secure_malloc_init`) and `OPENSSL_cleanse` are activated at engine boot.

## 3. Building & Testing

### Containerized Production/CI Build (Recommended)
```bash
docker compose -f docker/docker-compose.yml up --build
```

### Local Build with OpenSSL 3.5 LTS
```bash
export OPENSSL_DIR=/opt/openssl-3.5   # Windows: $env:OPENSSL_DIR = "$env:LOCALAPPDATA\OpenSSL-3.5.6"
cargo test --workspace --locked
```

## 4. Break-Glass Ceremony SOP (3-of-5 Quorum)
1. **Ceremony Bootstrap (Air-Gapped):**
   ```bash
   breakglass-mpc-cli dkg-init --threshold 3 --total 5 --out-dir ./ceremony
   breakglass-mpc-cli vss-split --threshold 3 --total 5 --out-dir ./ceremony-vss
   ```
   Set `PKI_BREAKGLASS_FROST_PUBKEY_HEX` on `ca-signer-service`, store each custodian package in separate hardware-encrypted vaults, and destroy the bootstrap host.
2. **Emergency Invocation (e.g., Compromised Intermediate CA):**
   ```bash
   breakglass-mpc-cli quorum-sign \
     --pubkey-package ./ceremony/frost_public_key_package.json \
     --custodian-key ./c1.json --custodian-key ./c3.json --custodian-key ./c5.json \
     --threshold 3 --operation revoke-ca --target <serial_hex> --ticket INC-2026-001 \
     --out-file ./breakglass-signed.json
   ```
