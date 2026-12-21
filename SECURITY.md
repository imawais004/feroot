# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` (`main`) | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Do **not** open public GitHub issues for undisclosed security vulnerabilities.

Report vulnerabilities privately through GitHub Security Advisories:
https://github.com/imawais004/feroot/security/advisories/new

Please include:

- `feroot` version (commit or package version)
- Python and OpenSSL versions
- Steps to reproduce
- Expected impact

## Security Scope & Known Limitations

`feroot` is designed for local and automated pure-PQC PKI management and has the following deliberate boundaries:

- **On-disk private keys**: Private keys are generated unencrypted via `openssl genpkey` (`feroot/openssl.py`). There is no passphrase protection, HSM, or KMS integration.
- **File permissions**: `set_private_key_permissions` (`feroot/store.py`) calls `os.chmod(key_path, 0o600)` and ignores `OSError`, which only enforces owner-only permissions on POSIX systems. On Windows, restrict ACLs on the PKI directory manually.
- **Revocation**: Revocation status is stored only in the local SQLite database (`pki.db`). `feroot` does not publish X.509 CRLs or serve OCSP. Running `feroot verify --no-revocation` or verifying certificates with external tools will not consult `pki.db`.
- **External cryptography backend**: All cryptographic operations delegate to the discovered OpenSSL `>= 3.5.0` binary (selected via `--openssl-bin`, `OPENSSL_BIN`, `OPENSSL_DIR`, default Windows install directories, or `PATH`). Cryptographic security depends on the integrity and patch level of that binary.
