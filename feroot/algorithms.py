"""Pure-PQC algorithm registry and allowlist (NIST FIPS 204 & FIPS 205)."""

from __future__ import annotations

from dataclasses import dataclass

from feroot.errors import PolicyError


@dataclass(frozen=True, slots=True)
class AlgorithmSpec:
    canonical_name: str
    openssl_name: str
    oid: str
    family: str
    nist_level: int
    default_ca_days: int
    max_ca_days: int
    default_leaf_days: int
    max_leaf_days: int


_ALGORITHMS: tuple[AlgorithmSpec, ...] = (
    AlgorithmSpec(
        canonical_name="ml-dsa-44",
        openssl_name="ML-DSA-44",
        oid="2.16.840.1.101.3.4.3.17",
        family="ML-DSA",
        nist_level=2,
        default_ca_days=3650,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="ml-dsa-65",
        openssl_name="ML-DSA-65",
        oid="2.16.840.1.101.3.4.3.18",
        family="ML-DSA",
        nist_level=3,
        default_ca_days=3650,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="ml-dsa-87",
        openssl_name="ML-DSA-87",
        oid="2.16.840.1.101.3.4.3.19",
        family="ML-DSA",
        nist_level=5,
        default_ca_days=3650,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-sha2-128s",
        openssl_name="SLH-DSA-SHA2-128s",
        oid="2.16.840.1.101.3.4.3.20",
        family="SLH-DSA",
        nist_level=1,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-sha2-128f",
        openssl_name="SLH-DSA-SHA2-128f",
        oid="2.16.840.1.101.3.4.3.21",
        family="SLH-DSA",
        nist_level=1,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-sha2-192s",
        openssl_name="SLH-DSA-SHA2-192s",
        oid="2.16.840.1.101.3.4.3.22",
        family="SLH-DSA",
        nist_level=3,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-sha2-192f",
        openssl_name="SLH-DSA-SHA2-192f",
        oid="2.16.840.1.101.3.4.3.23",
        family="SLH-DSA",
        nist_level=3,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-sha2-256s",
        openssl_name="SLH-DSA-SHA2-256s",
        oid="2.16.840.1.101.3.4.3.24",
        family="SLH-DSA",
        nist_level=5,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-sha2-256f",
        openssl_name="SLH-DSA-SHA2-256f",
        oid="2.16.840.1.101.3.4.3.25",
        family="SLH-DSA",
        nist_level=5,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-shake-128s",
        openssl_name="SLH-DSA-SHAKE-128s",
        oid="2.16.840.1.101.3.4.3.26",
        family="SLH-DSA",
        nist_level=1,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-shake-128f",
        openssl_name="SLH-DSA-SHAKE-128f",
        oid="2.16.840.1.101.3.4.3.27",
        family="SLH-DSA",
        nist_level=1,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-shake-192s",
        openssl_name="SLH-DSA-SHAKE-192s",
        oid="2.16.840.1.101.3.4.3.28",
        family="SLH-DSA",
        nist_level=3,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-shake-192f",
        openssl_name="SLH-DSA-SHAKE-192f",
        oid="2.16.840.1.101.3.4.3.29",
        family="SLH-DSA",
        nist_level=3,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-shake-256s",
        openssl_name="SLH-DSA-SHAKE-256s",
        oid="2.16.840.1.101.3.4.3.30",
        family="SLH-DSA",
        nist_level=5,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
    AlgorithmSpec(
        canonical_name="slh-dsa-shake-256f",
        openssl_name="SLH-DSA-SHAKE-256f",
        oid="2.16.840.1.101.3.4.3.31",
        family="SLH-DSA",
        nist_level=5,
        default_ca_days=7300,
        max_ca_days=7300,
        default_leaf_days=365,
        max_leaf_days=398,
    ),
)

_BY_NAME: dict[str, AlgorithmSpec] = {spec.canonical_name: spec for spec in _ALGORITHMS}
_BY_OID: dict[str, AlgorithmSpec] = {spec.oid: spec for spec in _ALGORITHMS}


def get_algorithm(name: str) -> AlgorithmSpec:
    """Resolve an allowlisted pure-PQC algorithm name or raise PolicyError."""
    if not isinstance(name, str):
        raise PolicyError(f"Unsupported non-PQC or invalid algorithm: {name!r}")
    normalized = name.strip().lower()
    spec = _BY_NAME.get(normalized)
    if spec is None:
        raise PolicyError(
            f"Algorithm {name!r} is rejected by pure-PQC policy; "
            "only FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) are allowed"
        )
    return spec


def get_algorithm_by_oid(oid: str) -> AlgorithmSpec:
    """Resolve an allowlisted pure-PQC algorithm OID or raise PolicyError."""
    if not isinstance(oid, str):
        raise PolicyError(f"Unsupported OID: {oid!r}")
    spec = _BY_OID.get(oid.strip())
    if spec is None:
        raise PolicyError(
            f"OID {oid!r} is rejected by pure-PQC policy; "
            "only FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) OIDs are allowed"
        )
    return spec


def list_algorithms() -> list[AlgorithmSpec]:
    """Return all 15 allowlisted pure-PQC algorithms in deterministic order."""
    return list(_ALGORITHMS)
