"""Exception hierarchy for feroot."""

from __future__ import annotations


class PkiError(Exception):
    """Base exception for all feroot PKI errors (CLI exit code 1)."""


class PolicyError(PkiError):
    """Pure-PQC algorithm, validity, pathlen, or X.509 policy violation (CLI exit code 2)."""


class VerificationError(PkiError):
    """Signature, chain linkage, trust anchor, date, or revocation failure (CLI exit code 3)."""


class OpenSslError(PkiError):
    """Missing/incompatible OpenSSL binary or OpenSSL CLI failure (CLI exit code 4)."""


class StoreError(PkiError):
    """Missing/corrupt PKI store, duplicate name, or unknown CA/certificate (CLI exit code 5)."""


class Asn1Error(PkiError):
    """Malformed DER/PEM certificate structure or unsupported X.509 version (CLI exit code 3)."""
