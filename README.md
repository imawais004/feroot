# feroot

`feroot` is a pure post-quantum cryptography (PQC) PKI CLI tool written in Python 3 stdlib and backed by OpenSSL 3.5+ and SQLite.

It strictly enforces NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) and NIST FIPS 205 (`SLH-DSA-SHA2-*`, `SLH-DSA-SHAKE-*`), rejecting classical and hybrid algorithms at both issuance and verification gates.

Issuance walks the full CA hierarchy up to `root`, rejecting new leaf or intermediate certificates if any signing or ancestor CA is revoked, expired, or would expire before the requested certificate (while preserving offline-root support where only `root`'s certificate is on disk).

## Prerequisites

- **Python** `>= 3.11` (zero external PyPI dependencies required)
- **OpenSSL** `>= 3.5.0` CLI (`openssl` on `PATH`, `OPENSSL_BIN`, `OPENSSL_DIR` including `bin/` and Windows `x64/bin/openssl.exe` layouts, or Windows `%LOCALAPPDATA%\OpenSSL-3.5*\x64\bin\openssl.exe`)

## Invocation & Installation

Run directly from the repository root without installing third-party dependencies:

```bash
python -m feroot --help
```

Or install in editable mode:

```bash
pip install -e .
feroot --help
```

## 5-Command Walkthrough

1. Initialize the Root CA (`slh-dsa-sha2-256s`, `pathlen:1`):

```bash
python -m feroot init
```

2. Create an Intermediate CA (`ml-dsa-65`, `pathlen:0`):

```bash
python -m feroot ca create --name intermediate
```

3. Issue a leaf certificate (`ml-dsa-65`):

```bash
python -m feroot issue --name api.internal --san dns:api.internal --eku server-auth
```

4. Verify the leaf certificate chain (pure-Python ASN.1 policy gate + SQLite revocation check + OpenSSL 3.5+ cryptographic verification):

```bash
python -m feroot verify api.internal
```

5. Revoke a certificate or CA and confirm verification (and any further issuance under a revoked CA or its descendants) fails:

```bash
python -m feroot revoke api.internal --reason keyCompromise
python -m feroot verify api.internal
```

## Contributors

- **Awais Ahmad** ([@imawais004](https://github.com/imawais004))
- **Antigravity** (Google DeepMind)
