"""feroot: Pure-PQC PKI CLI tool backed by OpenSSL 3.5+ and SQLite."""

from __future__ import annotations

from feroot.algorithms import AlgorithmSpec
from feroot.errors import (
    Asn1Error,
    OpenSslError,
    PkiError,
    PolicyError,
    StoreError,
    VerificationError,
)
from feroot.pki import PkiManager

__version__ = "0.1.2"

__all__ = [
    "__version__",
    "AlgorithmSpec",
    "Asn1Error",
    "OpenSslError",
    "PkiError",
    "PkiManager",
    "PolicyError",
    "StoreError",
    "VerificationError",
]
