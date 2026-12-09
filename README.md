# Fe Root (Iron Root)

**Quantum-Resistant Public Key Infrastructure built with Rust and OpenSSL 3.5 LTS.**

> **Why "Fe Root"?** **Fe** is the chemical symbol for Iron — representing a forged, unyielding root of trust built to withstand both classical and quantum-era attacks.

---

## What Is Fe Root?

**Fe Root** is a modern, microservices-based Certificate Authority (CA) and Public Key Infrastructure (PKI) designed to protect organizations against *"Harvest Now, Decrypt Later"* threats and future cryptographically relevant quantum computers — without forcing a disruptive flag-day cutover from existing systems.

It pairs **OpenSSL 3.5 LTS** (providing NIST-standardized post-quantum algorithms **ML-KEM**, **ML-DSA**, and **SLH-DSA**) with a **memory-safe Rust control plane**, hardware security module (HSM) integration, zero-knowledge administrator login, and quorum-gated emergency Break-Glass recovery.

---

## Key Features at a Glance

- **Quantum-Safe & Hybrid Certificates** — Issue classical (ECDSA, Ed25519), pure post-quantum (FIPS 204 ML-DSA, FIPS 205 SLH-DSA), **RFC 10073 Composite** hybrid, and **X.509v3 Catalyst** backward-compatible hybrid certificates.
- **Hybrid Post-Quantum TLS 1.3** — Enforces TLS 1.3 only with hybrid key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`) and strong AEAD ciphersuites.
- **Dual-Mode HSM Support (PKCS #11)** — Supports both next-generation **PKCS #11 v3.2** native PQC signing (`pkcs11-provider`) and **PKCS #11 v2.40** legacy HSMs via AES-256-GCM KEK-wrapped envelopes, plus an in-process software simulator strictly restricted to non-production dev/CI environments.
- **Zero-Knowledge Admin Authentication (OPAQUE + Argon2id)** — Administrators authenticate using **OPAQUE (RFC 9807)** with Argon2id key stretching (`>= 64 MiB` in production). The server never sees plaintext passwords, and sessions issue short-lived HMAC-SHA384 tokens bound to mTLS client certificate thumbprints.
- **Mandatory Quorum Break-Glass (FROST + VSS)** — Emergency actions (revoking a compromised CA, freezing issuance, unsealing an HSM) require a $t$-of-$n$ **FROST threshold signature** (`frost-ed25519`). No single operator or machine ever holds the complete emergency key. Master recovery keys are split using **Verifiable Secret Sharing (VSS)** with SHA3-256 commitments.
- **Encrypted Storage & Tamper-Evident Audit Trail** — Every database record is protected with **AES-256-GCM envelope encryption** (AAD-bound to table, record ID, and tenant to stop cross-row swapping), and every action is recorded in an append-only **SHA3-256 hash-chained audit log**.
- **Strict Memory Safety** — `#![forbid(unsafe_code)]` is enforced across the entire workspace except inside one isolated, RAII-wrapped OpenSSL FFI module (`crates/feroot-crypto-engine/src/ffi/mod.rs`). Secrets automatically zeroize on drop.
- **Verifiable Supply Chain** — Reproducible multi-stage container builds (non-root UID `65532`, read-only filesystem), CycloneDX SBOMs, Grype vulnerability gating, `cargo-deny` policy enforcement, Sigstore Cosign signing, and SLSA Level 3 build provenance.

---

## Architecture Overview

Fe Root follows the **Twelve-Factor App** methodology: all services are stateless, configured strictly via environment variables, emit structured JSON logs to `stdout`, and treat databases and HSMs as attached backing resources.

```text
                        ┌────────────────────────────────────┐
                        │  Clients / Admins / Operators      │
                        │  (TLS 1.3 Hybrid + mTLS / CLI)     │
                        └────────┬─────────────────┬─────────┘
                                 │                 │
                       HTTPS/JSON│                 │HTTPS (OCSP / CRL)
                                 ▼                 ▼
                    ┌────────────────────┐   ┌────────────────────┐
                    │   ra-api-service   │   │ validation-service │
                    │ (Port 8443)        │   │ (Port 8080)        │
                    │ • OPAQUE ZK Auth   │   │ • OCSP (RFC 6960)  │
                    │ • RBAC + mTLS      │   │ • CRL  (RFC 5280)  │
                    │ • CSR Intake       │   │ • Bounded Cache    │
                    └─────────┬──────────┘   └─────────┬──────────┘
                              │                        │
                              └───────────┬────────────┘
                                          │ Internal gRPC (mTLS 1.3)
                                          ▼
                            ┌──────────────────────────┐
                            │    ca-signer-service     │
                            │    (Port 9443)           │
                            │ • X.509 Policy & Signing │
                            │ • FROST Break-Glass Gate │
                            └─────┬──────────────┬─────┘
                                  │              │
                     PKCS #11 /   │              │ AES-256-GCM Envelope
                     OpenSSL 3.5  │              │ + SHA3-256 Audit Chain
                                  ▼              ▼
                         ┌──────────────┐ ┌────────────────┐
                         │ PKCS #11 HSM │ │ PostgreSQL 16+ │
                         │ (Root/CA Key)│ │ (Encrypted DB) │
                         └──────────────┘ └────────────────┘

         Offline / Air-Gapped Ceremonies:  breakglass-mpc-cli (FROST DKG, Quorum Sign, VSS)
```

### Services

| Service | Default Port | Role |
| --- | --- | --- |
| [`ca-signer-service`](services/ca-signer-service) | `9443` (gRPC) | Core Certificate Authority signer and FROST Break-Glass executor. Holds zero local state and delegates signing/key wrapping to the HSM. |
| [`ra-api-service`](services/ra-api-service) | `8443` (HTTP/TLS) | Public-facing Registration Authority gateway handling OPAQUE zero-knowledge admin login, RBAC enforcement, certificate issuance/revocation requests, and audit verification. |
| [`validation-service`](services/validation-service) | `8080` (HTTP/TLS) | Horizontally scalable OCSP and CRL responder that caches signed assertions with bounded TTLs. |
| [`breakglass-mpc-cli`](services/breakglass-mpc-cli) | CLI (offline/admin) | Operator CLI for air-gapped FROST $t$-of-$n$ DKG ceremonies, threshold emergency signing, VSS KEK splitting/recovery, and OPAQUE admin registration. |

### Workspace Crates

| Crate | Purpose |
| --- | --- |
| [`feroot-config`](crates/feroot-config) | Fail-fast Twelve-Factor environment configuration loader and production security guardrails. |
| [`feroot-proto`](crates/feroot-proto) | Generated Tonic gRPC and Prost Protobuf contracts from [`proto/pki/v1/`](proto/pki/v1). |
| [`feroot-crypto-engine`](crates/feroot-crypto-engine) | Isolated OpenSSL 3.5 C FFI boundary, pure/Composite/Catalyst X.509 builders, AES-256-GCM envelope encryption, and TLS 1.3 hybrid transport policy. |
| [`feroot-hsm-pkcs11`](crates/feroot-hsm-pkcs11) | Unified PKCS #11 HSM abstraction (`Pkcs11Native`, `Pkcs11KekWrapped`, and dev-only `DevSoftwareMock`). |
| [`feroot-zk-auth`](crates/feroot-zk-auth) | OPAQUE (RFC 9807) + Argon2id zero-knowledge authentication and mTLS-bound RBAC session tokens. |
| [`feroot-breakglass-mpc`](crates/feroot-breakglass-mpc) | FROST Ed25519 trustless DKG & threshold signing + constant-time `GF(256)` Verifiable Secret Sharing. |
| [`feroot-storage`](crates/feroot-storage) | AES-256-GCM envelope-encrypted PostgreSQL 16+ and in-memory repositories with SHA3-256 hash-chained audit logging. |

---

## Supported Certificate Profiles

Fe Root enforces strict key-usage policies (blocking encryption/key-agreement bits on signature-only PQC and composite certificates) and validity ceilings (**398 days** for leaf certificates, **10 years** for Intermediate CAs, and **20 years** for SLH-DSA Root CAs).

| Category | Profiles | Notes |
| --- | --- | --- |
| **Classical** | `EccP256`, `EccP384`, `Ed25519` | Legacy interoperability |
| **Pure Post-Quantum (NIST FIPS 204 / 205)** | `MlDsa44`, `MlDsa65`, `MlDsa87`, `SlhDsaSha2_128s`, `SlhDsaSha2_256s` | Stateless hash-based `SLH-DSA-SHA2-256s` recommended for long-lived Root CAs |
| **Composite Hybrid (RFC 10073)** | `CompositeMlDsa44P256`, `CompositeMlDsa65P384` *(default enterprise)*, `CompositeMlDsa87P384`, `CompositeMlDsa87P521` | Atomic dual-signature verification with domain-separated pre-hashing (Weak Non-Separability) |
| **Catalyst Hybrid (X.509v3)** | `CatalystP384MlDsa65`, `CatalystP384SlhDsa256s` | Classical ECDSA P-384 primary signature + non-critical PQC alternative extensions (`2.5.29.72`–`74`) so legacy parsers keep working |

---

## Quick Start

### Option 1: Run the Full Stack with Docker Compose (Recommended)

This builds OpenSSL 3.5.6, `pkcs11-provider`, and all Fe Root Rust services inside hardened non-root containers alongside PostgreSQL 16 and Valkey 8:

```bash
docker compose -f docker/docker-compose.yml up --build
```

Once running:
- **RA API**: `http://localhost:8443/healthz` and `http://localhost:8443/readyz`
- **Validation (OCSP/CRL)**: `http://localhost:8080/healthz`
- **CA Signer (gRPC)**: `localhost:9443`

### Option 2: Build & Test Locally

**Prerequisites:**
- Rust `1.85+` (pinned via [`rust-toolchain.toml`](rust-toolchain.toml))
- OpenSSL `3.5 LTS` (`libcrypto` + `libssl`)
- Protocol Buffers compiler (`protoc`)

**Linux / macOS:**
```bash
export OPENSSL_DIR=/opt/openssl-3.5
export LD_LIBRARY_PATH=/opt/openssl-3.5/lib
cargo test --workspace
```

**Windows (PowerShell):**
```powershell
$env:OPENSSL_DIR = "$env:LOCALAPPDATA\OpenSSL-3.5.6"
$env:PATH = "$env:OPENSSL_DIR\bin;$env:PATH"
cargo test --workspace
```

---

## API & CLI Quick Reference

### Registration Authority HTTP API (`ra-api-service`)

| Method & Path | Description |
| --- | --- |
| `GET /healthz` | Liveness probe |
| `GET /readyz` | Readiness probe (verifies SHA3-256 audit chain integrity) |
| `POST /v1/auth/register/start` | Step 1 of zero-knowledge OPAQUE admin registration |
| `POST /v1/auth/register/finish` | Step 2 of OPAQUE admin registration (stores encrypted password file) |
| `POST /v1/auth/login/start` | Step 1 of zero-knowledge OPAQUE login (timing-safe dummy eval on unknown users) |
| `POST /v1/auth/login/finish` | Step 2 of OPAQUE login; returns mTLS-bound RBAC session token |
| `POST /v1/certificates/issue` | Requests certificate issuance under a chosen classical/PQC/hybrid profile |
| `POST /v1/certificates/{serial}/revoke` | Revokes an issued certificate and appends to the audit chain |
| `GET /v1/audit/verify` | Verifies the entire SHA3-256 hash-chained audit log |

### Validation Responder HTTP API (`validation-service`)

| Method & Path | Description |
| --- | --- |
| `GET /healthz` | Liveness probe |
| `POST /ocsp` | OCSP certificate status lookup (`{ "serial_hex": "...", "nonce_hex": "..." }`) |
| `GET /ocsp/{serial}` | Cached OCSP status lookup by certificate serial |
| `GET /crl/{ca_id}` | Fetches the latest signed Certificate Revocation List |

### Internal gRPC Services (`ca-signer-service`)

Defined in [`proto/pki/v1/ca.proto`](proto/pki/v1/ca.proto) and [`proto/pki/v1/breakglass.proto`](proto/pki/v1/breakglass.proto):
- **`CertificateAuthorityService`**: `SignCertificate`, `RevokeCertificate`, `GetCaChain`, `GenerateCrl`, `SignOcspResponse`, `VerifyAuditChain`
- **`BreakGlassService`**: `ExecuteBreakGlassAction` (`EmergencyRevokeCa`, `EmergencyFreezeIssuance`, `EmergencyUnfreezeIssuance`, `AuthorizeHsmUnseal`, `ForceCrlPublish`)

### Break-Glass & Admin CLI (`breakglass-mpc-cli`)

**1. Bootstrap a 3-of-5 Break-Glass Quorum (Air-Gapped Ceremony):**
```bash
# Generate FROST threshold custodian bundles & group verifying key
breakglass-mpc-cli dkg-init --threshold 3 --total 5 --out-dir ./ceremony

# Split a 32-byte HSM Master Recovery KEK into 5 verifiable shares (3 required to recover)
breakglass-mpc-cli vss-split --threshold 3 --total 5 --out-dir ./ceremony-vss
```
Configure `PKI_BREAKGLASS_FROST_PUBKEY_HEX` on `ca-signer-service` using the generated public key, move each `custodian_*_key_package.json` to a separate hardware-encrypted vault, and destroy the bootstrap host.

**2. Execute an Emergency Quorum Signature (e.g., Revoke Compromised CA):**
```bash
breakglass-mpc-cli quorum-sign \
  --pubkey-package ./ceremony/frost_public_key_package.json \
  --custodian-key ./ceremony/custodian_1_key_package.json \
  --custodian-key ./ceremony/custodian_3_key_package.json \
  --custodian-key ./ceremony/custodian_5_key_package.json \
  --threshold 3 \
  --operation revoke-ca \
  --target <serial_hex> \
  --ticket INC-2026-001 \
  --out-file ./breakglass-signed.json
```

**3. Verify & Recover an HSM Recovery KEK from VSS Shares:**
```bash
breakglass-mpc-cli vss-recover \
  --manifest ./ceremony-vss/vss_manifest.json \
  --share ./ceremony-vss/vss_custodian_1.json \
  --share ./ceremony-vss/vss_custodian_3.json \
  --share ./ceremony-vss/vss_custodian_5.json
```

**4. Register an Administrator via Zero-Knowledge OPAQUE:**
```bash
breakglass-mpc-cli admin-register \
  --ra-url https://ra.feroot.internal:8443 \
  --admin-id alice@feroot.internal \
  --role CaOperator \
  --password "<strong-passphrase>"
```

---

## Configuration (Environment Variables)

Fe Root validates all settings fail-fast at startup. When `PKI_ENV=production`, insecure settings (such as `dev-software-mock` HSM, TLS 1.2 fallback, or Argon2id memory `< 65536 KiB`) are **hard-rejected**.

| Variable | Default | Description |
| --- | --- | --- |
| `PKI_ENV` | `development` | Runtime environment (`development`, `staging`, `production`) |
| `PKI_SERVICE_NAME` | per-binary | Service identifier used in structured logs |
| `PKI_BIND_ADDR` | `0.0.0.0:9443` / `8443` / `8080` | Socket bind address |
| `PKI_TLS_ENFORCE_13_ONLY` | `true` | Must remain `true`; disabling TLS 1.3 enforcement is prohibited |
| `PKI_TLS_GROUPS` | `X25519MLKEM768:SecP384r1MLKEM1024:X25519` | OpenSSL 3.5 TLS 1.3 hybrid key-exchange groups |
| `PKI_TLS_REQUIRE_MTLS` | `true` in prod | Require client mTLS certificates |
| `PKI_HSM_MODE` | `dev-software-mock` | `pkcs11-native`, `pkcs11-kek-wrapped`, or `dev-software-mock` (dev only) |
| `PKCS11_MODULE_PATH` | *(required for PKCS#11)* | Path to vendor HSM or SoftHSM2 `.so` / `.dll` library |
| `PKCS11_TOKEN_LABEL` | `feroot-token` | PKCS #11 token label |
| `PKI_HSM_KEK_LABEL` | `feroot-master-kek-v1` | HSM Key Encryption Key (KEK) label for envelope encryption |
| `PKI_CA_SIGNING_KEY_URI` | `pkcs11:token=feroot-token;object=ca-mldsa65;type=private` | PKCS #11 URI for the active CA signing key |
| `PKI_CA_ISSUER_DN` | `CN=Fe Root Production Issuing CA,O=Fe Root` | Issuing CA Distinguished Name |
| `DATABASE_URL` | *(in-memory dev fallback)* | PostgreSQL 16+ connection string |
| `PKI_ARGON2_MEMORY_KIB` | `65536` | Argon2id memory cost in KiB (`>= 65536` in production) |
| `PKI_BREAKGLASS_THRESHOLD_T` | `3` | Minimum FROST custodians required (`2 <= t <= n`) |
| `PKI_BREAKGLASS_TOTAL_N` | `5` | Total FROST custodians |
| `PKI_BREAKGLASS_FROST_PUBKEY_HEX` | *(none)* | Hex-encoded 32-byte FROST Ed25519 group verifying key |
| `OPENSSL_CONF` | `/etc/feroot/openssl-feroot.cnf` | OpenSSL 3.5 config (`config/openssl-feroot.cnf` or `config/openssl-pkcs11-hsm.cnf`) |

---

## Supply Chain & Provenance Verification

Before promoting a Fe Root container image or binary to production, verify its Sigstore Cosign signature, SLSA Level 3 build provenance, and CycloneDX SBOM:

**Linux / macOS:**
```bash
./supply-chain/verify-provenance.sh <oci-image-digest-or-binary>
```

**Windows (PowerShell):**
```powershell
.\supply-chain\verify-provenance.ps1 -Artifact <oci-image-digest-or-binary>
```

---

## Repository Layout

```text
.
├── Cargo.toml                         # Rust workspace & shared security lints
├── deny.toml                          # cargo-deny license, advisory & banned-crate policy
├── rust-toolchain.toml                # Pinned Rust toolchain (rustfmt, clippy)
├── config/
│   ├── openssl-feroot.cnf             # OpenSSL 3.5 LTS PQC & TLS 1.3 hybrid config
│   └── openssl-pkcs11-hsm.cnf         # OpenSSL 3.5 + pkcs11-provider HSM config
├── crates/
│   ├── feroot-breakglass-mpc/         # FROST threshold signatures + GF(256) VSS
│   ├── feroot-config/                 # Twelve-Factor config & fail-fast policy checks
│   ├── feroot-crypto-engine/          # OpenSSL 3.5 FFI, X.509 profiles, AES-GCM envelopes
│   ├── feroot-hsm-pkcs11/             # PKCS #11 v3.2 / v2.40 + dev mock HSM drivers
│   ├── feroot-proto/                  # Tonic gRPC / Prost Protobuf bindings
│   ├── feroot-storage/                # Encrypted PostgreSQL & memory stores + audit chain
│   └── feroot-zk-auth/                # OPAQUE (RFC 9807) + Argon2id + RBAC tokens
├── services/
│   ├── ca-signer-service/             # Core gRPC Certificate Authority & Break-Glass gate
│   ├── ra-api-service/                # REST Registration Authority & ZK Admin Auth gateway
│   ├── validation-service/            # Stateless OCSP & CRL responder
│   └── breakglass-mpc-cli/            # Operator ceremony & admin registration CLI
├── proto/pki/v1/                      # Protobuf service definitions
├── docker/                            # Reproducible multi-stage Dockerfile & Compose stack
├── supply-chain/                      # Pre-deployment Cosign / SLSA / SBOM verifiers
├── docs/ARCHITECTURE.md               # Deep-dive architecture & ceremony SOP
└── .github/workflows/                 # Automated CI, audit, SBOM & SLSA attestation
```

For deeper architectural details and ceremony SOPs, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## License

Licensed under the **Apache License, Version 2.0**.
