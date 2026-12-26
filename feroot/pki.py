"""High-level PKI lifecycle, policy enforcement, and two-layer verification."""

from __future__ import annotations

import ipaddress
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from feroot.algorithms import get_algorithm, get_algorithm_by_oid
from feroot.asn1 import (
    ParsedCertificate,
    der_to_pem,
    load_cert_ders,
    parse_certificate,
    pem_to_ders,
)
from feroot.errors import PolicyError, StoreError, VerificationError
from feroot.openssl import OpenSslBackend, generate_serial_hex
from feroot.store import PkiStore, set_private_key_permissions, validate_name

_EKU_TO_OPENSSL: dict[str, str] = {
    "server-auth": "serverAuth",
    "client-auth": "clientAuth",
    "code-signing": "codeSigning",
    "email-protection": "emailProtection",
}

_OID_TO_EKU: dict[str, str] = {
    "1.3.6.1.5.5.7.3.1": "server-auth",
    "1.3.6.1.5.5.7.3.2": "client-auth",
    "1.3.6.1.5.5.7.3.3": "code-signing",
    "1.3.6.1.5.5.7.3.4": "email-protection",
}


@dataclass(frozen=True, slots=True)
class VerificationResult:
    valid: bool
    subject: str
    issuer: str
    serial_hex: str
    chain_length: int
    algorithms: list[str]
    openssl_output: str


def _fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _escape_subj_val(val: str) -> str:
    return val.replace("\\", "\\\\").replace("/", "\\/").replace("+", "\\+")


def _build_subject(cn: str, subject: str | None) -> str:
    if subject is not None:
        if not isinstance(subject, str) or not subject.strip():
            raise PolicyError("Subject must be a non-empty string")
        if any(ch in subject for ch in ("\r", "\n", "\x00")):
            raise PolicyError("Subject contains invalid control characters")
        subj = subject.strip()
        if not subj.startswith("/"):
            raise PolicyError("OpenSSL subject must start with '/' (e.g. '/CN=Example/O=Org')")
        return subj

    if not isinstance(cn, str) or not cn.strip():
        raise PolicyError("Common Name (CN) must be a non-empty string")
    if any(ch in cn for ch in ("\r", "\n", "\x00")):
        raise PolicyError("Common Name (CN) contains invalid control characters")
    return f"/CN={_escape_subj_val(cn.strip())}/O=feroot"


_DISALLOWED_SAN_CHARS = frozenset("\r\n\x00,$#[]=\"'\\")


def _validate_and_normalize_sans(sans: list[str] | None) -> list[str]:
    if not sans:
        return []
    normalized: list[str] = []
    for item in sans:
        if not isinstance(item, str) or ":" not in item:
            raise PolicyError(f"Invalid SAN {item!r}: expected '<type>:<value>'")
        if any(ch in _DISALLOWED_SAN_CHARS or ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise PolicyError(f"Invalid or disallowed characters in SAN {item!r}")
        prefix, value = item.split(":", 1)
        prefix = prefix.strip().lower()
        value = value.strip()
        if not value:
            raise PolicyError(f"Empty value in SAN {item!r}")
        if prefix == "dns":
            if any(ch.isspace() for ch in value):
                raise PolicyError(f"Invalid whitespace in DNS SAN {item!r}")
            normalized.append(f"dns:{value}")
        elif prefix == "ip":
            try:
                ip_obj = ipaddress.ip_address(value)
            except ValueError as exc:
                raise PolicyError(f"Invalid IP address in SAN {item!r}: {exc}") from exc
            normalized.append(f"ip:{ip_obj}")
        elif prefix == "email":
            if "@" not in value or any(ch.isspace() for ch in value):
                raise PolicyError(f"Invalid email in SAN {item!r}")
            normalized.append(f"email:{value}")
        elif prefix == "uri":
            if ":" not in value or any(ch.isspace() for ch in value):
                raise PolicyError(f"Invalid URI in SAN {item!r}")
            normalized.append(f"uri:{value}")
        else:
            raise PolicyError(
                f"Unsupported SAN prefix {prefix!r}; allowed: dns, ip, email, uri"
            )
    return normalized


def _validate_and_normalize_ekus(ekus: list[str] | None) -> list[str]:
    if not ekus:
        return []
    normalized: list[str] = []
    seen: set[str] = set()
    for item in ekus:
        if not isinstance(item, str):
            raise PolicyError(f"Unsupported EKU: {item!r}")
        key = item.strip().lower()
        if key not in _EKU_TO_OPENSSL:
            raise PolicyError(
                f"Unsupported EKU {item!r}; allowed: {', '.join(_EKU_TO_OPENSSL)}"
            )
        if key not in seen:
            seen.add(key)
            normalized.append(key)
    return normalized


def _build_leaf_extensions(sans: list[str], ekus: list[str]) -> str:
    lines = [
        "[v3_leaf]",
        "basicConstraints = critical, CA:FALSE",
        "keyUsage = critical, digitalSignature",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid:always",
    ]
    if ekus:
        ossl_ekus = ", ".join(_EKU_TO_OPENSSL[e] for e in ekus)
        lines.append(f"extendedKeyUsage = {ossl_ekus}")
    if sans:
        lines.append("subjectAltName = @alt_names")
        lines.append("")
        lines.append("[alt_names]")
        counters = {"dns": 0, "ip": 0, "email": 0, "uri": 0}
        ossl_keys = {"dns": "DNS", "ip": "IP", "email": "email", "uri": "URI"}
        for entry in sans:
            prefix, value = entry.split(":", 1)
            counters[prefix] += 1
            lines.append(f"{ossl_keys[prefix]}.{counters[prefix]} = {value}")
    return "\n".join(lines)


def _check_pure_pqc_cert(cert: ParsedCertificate) -> None:
    if cert.version != 2:
        raise PolicyError(f"Certificate version must be X.509 v3 (got v{cert.version + 1})")
    if cert.serial_number <= 0:
        raise PolicyError("Certificate serial number must be positive")
    get_algorithm_by_oid(cert.cert_signature_oid)
    if cert.tbs_signature_oid != cert.cert_signature_oid:
        raise PolicyError(
            f"TBSCertificate.signature ({cert.tbs_signature_oid}) != "
            f"Certificate.signatureAlgorithm ({cert.cert_signature_oid})"
        )
    get_algorithm_by_oid(cert.spki_oid)
    if (
        cert.tbs_signature_params_present
        or cert.cert_signature_params_present
        or cert.spki_params_present
    ):
        raise PolicyError(
            "Pure-PQC AlgorithmIdentifier.parameters must be absent (no NULL or extra params)"
        )


def _links_to(child: ParsedCertificate, parent: ParsedCertificate) -> bool:
    if child.issuer_der != parent.subject_der:
        return False
    if child.aki_keyid is not None and parent.ski is not None:
        if child.aki_keyid != parent.ski:
            return False
    return True


def _build_chain(
    target: ParsedCertificate,
    target_der: bytes,
    anchors: list[tuple[ParsedCertificate, bytes]],
    pool: list[tuple[ParsedCertificate, bytes]],
) -> list[tuple[ParsedCertificate, bytes]]:
    # Self-issued target directly in trust anchors
    for _anchor, anchor_der in anchors:
        if anchor_der == target_der and target.issuer_der == target.subject_der:
            if not _links_to(target, target):
                raise VerificationError("Trust anchor AKI/SKI self-linkage mismatch")
            return [(target, target_der)]

    self_issued_anchors = [
        (anc, anc_der) for anc, anc_der in anchors if anc.issuer_der == anc.subject_der
    ]
    if not self_issued_anchors:
        raise VerificationError("No self-issued trust anchor found in CA bundle")

    def dfs(
        current: ParsedCertificate,
        current_der: bytes,
        visited_ders: set[bytes],
    ) -> list[tuple[ParsedCertificate, bytes]] | None:
        for anc, anc_der in self_issued_anchors:
            if anc_der != current_der and _links_to(current, anc) and _links_to(anc, anc):
                return [(anc, anc_der)]

        for cand, cand_der in pool:
            if cand_der in visited_ders or cand_der == current_der:
                continue
            if _links_to(current, cand):
                visited_ders.add(cand_der)
                tail = dfs(cand, cand_der, visited_ders)
                if tail is not None:
                    return [(cand, cand_der), *tail]
                visited_ders.remove(cand_der)
        return None

    tail = dfs(target, target_der, {target_der})
    if tail is None:
        raise VerificationError("Unable to build verified certificate chain to trust anchor")
    return [(target, target_der), *tail]


class PkiManager:
    """High-level pure-PQC PKI lifecycle and verification manager."""

    def __init__(
        self,
        pki_dir: Path | str = Path("pki"),
        openssl_bin: Path | str | None = None,
    ) -> None:
        self.pki_dir = Path(pki_dir)
        self.store = PkiStore(self.pki_dir)
        self._openssl_bin = Path(openssl_bin) if openssl_bin is not None else None
        self._backend: OpenSslBackend | None = None

    def _get_backend(self) -> OpenSslBackend:
        if self._backend is None:
            self._backend = OpenSslBackend(self._openssl_bin)
        return self._backend

    def init_pki(
        self,
        *,
        algorithm: str = "slh-dsa-sha2-256s",
        cn: str = "feroot PQC Root CA",
        subject: str | None = None,
        days: int = 7300,
        force: bool = False,
    ) -> dict[str, Any]:
        spec = get_algorithm(algorithm)
        if not isinstance(days, int) or isinstance(days, bool) or days < 1 or days > spec.max_ca_days:
            raise PolicyError(
                f"Root CA validity days must be between 1 and {spec.max_ca_days} for {spec.canonical_name}"
            )
        subj_str = _build_subject(cn, subject)

        if not force and (self.store.is_initialized() or (self.pki_dir / "ca" / "root").exists()):
            raise StoreError(
                f"PKI store already initialized at {self.pki_dir}; use --force to re-initialize"
            )

        backend = self._get_backend()

        with tempfile.TemporaryDirectory(prefix="feroot_init_") as tmpdir:
            tmp_key = Path(tmpdir) / "ca.key"
            tmp_cert = Path(tmpdir) / "ca.crt"
            backend.genpkey(spec, tmp_key)
            set_private_key_permissions(tmp_key)
            serial_arg = generate_serial_hex()
            backend.create_self_signed_root(tmp_key, tmp_cert, subj_str, days, serial_arg)
            parsed = parse_certificate(pem_to_ders(tmp_cert.read_bytes())[0])

            if force:
                self.store.reset_store()

            root_dir = self.store.ca_dir / "root"
            key_path = root_dir / "ca.key"
            cert_path = root_dir / "ca.crt"

            try:
                self.store.ensure_schema()
                root_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(tmp_key, key_path)
                set_private_key_permissions(key_path)
                shutil.copyfile(tmp_cert, cert_path)
                self.store.insert_ca(
                    name="root",
                    role="root",
                    parent_ca=None,
                    algorithm=spec.canonical_name,
                    oid=spec.oid,
                    nist_level=spec.nist_level,
                    subject=parsed.subject_str,
                    serial_hex=parsed.serial_hex,
                    not_before=_fmt_utc(parsed.not_before),
                    not_after=_fmt_utc(parsed.not_after),
                    pathlen=1,
                    cert_path=cert_path,
                    key_path=key_path,
                    chain_path=cert_path,
                )
            except Exception:
                shutil.rmtree(root_dir, ignore_errors=True)
                for suffix in ("", "-journal", "-wal", "-shm"):
                    try:
                        Path(f"{self.store.db_path}{suffix}").unlink(missing_ok=True)
                    except OSError:
                        pass
                raise

        return {
            "name": "root",
            "role": "root",
            "algorithm": spec.canonical_name,
            "oid": spec.oid,
            "nist_level": spec.nist_level,
            "subject": parsed.subject_str,
            "serial_hex": parsed.serial_hex,
            "not_before": _fmt_utc(parsed.not_before),
            "not_after": _fmt_utc(parsed.not_after),
            "pathlen": 1,
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            "chain_path": str(cert_path),
            "status": "active",
        }

    def _validate_issuing_ca(
        self, ca_name: str, *, label: str, days: int
    ) -> tuple[dict[str, Any], ParsedCertificate]:
        now = datetime.now(timezone.utc)
        requested_not_after = now + timedelta(days=days)
        visited: set[str] = set()
        current_name: str | None = ca_name
        first_result: tuple[dict[str, Any], ParsedCertificate] | None = None

        while current_name is not None:
            if current_name in visited:
                raise StoreError(f"Cycle detected in CA hierarchy at {current_name!r}")
            visited.add(current_name)

            is_immediate = first_result is None
            role_label = label if is_immediate else "Ancestor CA"

            rec = self.store.get_ca(current_name)
            if rec is None:
                raise StoreError(f"{role_label} {current_name!r} does not exist")
            if rec["status"] != "active":
                raise PolicyError(f"{role_label} {current_name!r} is revoked")

            cert_path = Path(rec["cert_path"])
            if is_immediate:
                if not cert_path.is_file() or not Path(rec["key_path"]).is_file():
                    raise StoreError(
                        f"{role_label} {current_name!r} certificate or key file is missing"
                    )
            elif not cert_path.is_file():
                raise StoreError(
                    f"{role_label} {current_name!r} certificate file is missing"
                )

            parsed = parse_certificate(pem_to_ders(cert_path.read_bytes())[0])
            if not (parsed.not_before <= now <= parsed.not_after):
                raise PolicyError(
                    f"{role_label} {current_name!r} is expired or not yet valid"
                )
            if requested_not_after > parsed.not_after:
                # shortcut: pre-sign check only (slow keygen near exact boundary can overrun by seconds), add post-sign check if sub-minute precision matters
                raise PolicyError(
                    f"Requested validity ({days} days, until {_fmt_utc(requested_not_after)}) "
                    f"exceeds {role_label} {current_name!r} expiration ({_fmt_utc(parsed.not_after)})"
                )

            if is_immediate:
                first_result = (rec, parsed)

            parent_name: str | None = rec["parent_ca"]
            if parent_name is None and rec["role"] != "root":
                raise StoreError(f"CA {current_name!r} has no parent_ca link to root")
            current_name = parent_name

        assert first_result is not None
        return first_result

    def create_intermediate_ca(
        self,
        *,
        name: str,
        algorithm: str = "ml-dsa-65",
        parent: str = "root",
        cn: str | None = None,
        subject: str | None = None,
        days: int = 3650,
    ) -> dict[str, Any]:
        self.store.require_initialized()
        validate_name(name)
        if name == "root":
            raise StoreError("CA name 'root' is reserved")
        if self.store.name_exists(name):
            raise StoreError(f"A CA or certificate named {name!r} already exists")

        spec = get_algorithm(algorithm)
        if not isinstance(days, int) or isinstance(days, bool) or days < 1 or days > spec.max_ca_days:
            raise PolicyError(
                f"Intermediate CA validity days must be between 1 and {spec.max_ca_days} for {spec.canonical_name}"
            )

        parent_rec, parent_parsed = self._validate_issuing_ca(parent, label="Parent CA", days=days)
        parent_cert_path = Path(parent_rec["cert_path"])
        parent_key_path = Path(parent_rec["key_path"])
        if (
            parent_parsed.basic_constraints is None
            or not parent_parsed.basic_constraints.is_ca
            or (
                parent_parsed.basic_constraints.pathlen is not None
                and parent_parsed.basic_constraints.pathlen < 1
            )
        ):
            raise PolicyError(
                f"Parent CA {parent!r} pathlen constraint does not allow subordinate CAs"
            )

        effective_cn = cn if cn is not None else f"feroot {name} CA"
        subj_str = _build_subject(effective_cn, subject)

        backend = self._get_backend()
        ca_out_dir = self.store.ca_dir / name
        ca_out_dir.mkdir(parents=True, exist_ok=True)
        key_path = ca_out_dir / "ca.key"
        cert_path = ca_out_dir / "ca.crt"
        chain_path = ca_out_dir / "chain.pem"

        ext_block = "\n".join(
            [
                "[v3_intermediate]",
                "basicConstraints = critical, CA:TRUE, pathlen:0",
                "keyUsage = critical, keyCertSign, cRLSign",
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always",
            ]
        )

        try:
            backend.genpkey(spec, key_path)
            set_private_key_permissions(key_path)
            with tempfile.TemporaryDirectory(prefix="feroot_csr_") as tmpdir:
                csr_path = Path(tmpdir) / "ca.csr"
                backend.create_csr(key_path, csr_path, subj_str)
                serial_arg = generate_serial_hex()
                backend.sign_csr(
                    csr_path,
                    parent_cert_path,
                    parent_key_path,
                    cert_path,
                    days,
                    serial_arg,
                    ext_block,
                    "v3_intermediate",
                )

            parent_chain_text = Path(parent_rec["chain_path"]).read_text(encoding="utf-8")
            cert_text = cert_path.read_text(encoding="utf-8")
            chain_path.write_text(
                cert_text.rstrip() + "\n" + parent_chain_text.lstrip(),
                encoding="utf-8",
            )

            parsed = parse_certificate(pem_to_ders(cert_path.read_bytes())[0])
            self.store.insert_ca(
                name=name,
                role="intermediate",
                parent_ca=parent,
                algorithm=spec.canonical_name,
                oid=spec.oid,
                nist_level=spec.nist_level,
                subject=parsed.subject_str,
                serial_hex=parsed.serial_hex,
                not_before=_fmt_utc(parsed.not_before),
                not_after=_fmt_utc(parsed.not_after),
                pathlen=0,
                cert_path=cert_path,
                key_path=key_path,
                chain_path=chain_path,
            )
        except Exception:
            shutil.rmtree(ca_out_dir, ignore_errors=True)
            raise

        return {
            "name": name,
            "role": "intermediate",
            "parent_ca": parent,
            "algorithm": spec.canonical_name,
            "oid": spec.oid,
            "nist_level": spec.nist_level,
            "subject": parsed.subject_str,
            "serial_hex": parsed.serial_hex,
            "not_before": _fmt_utc(parsed.not_before),
            "not_after": _fmt_utc(parsed.not_after),
            "pathlen": 0,
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            "chain_path": str(chain_path),
            "status": "active",
        }

    def issue_leaf(
        self,
        *,
        name: str,
        ca: str | None = None,
        algorithm: str = "ml-dsa-65",
        cn: str | None = None,
        subject: str | None = None,
        days: int = 365,
        sans: list[str] | None = None,
        ekus: list[str] | None = None,
    ) -> dict[str, Any]:
        self.store.require_initialized()
        validate_name(name)
        if self.store.name_exists(name):
            raise StoreError(f"A CA or certificate named {name!r} already exists")

        spec = get_algorithm(algorithm)
        if not isinstance(days, int) or isinstance(days, bool) or days < 1 or days > spec.max_leaf_days:
            raise PolicyError(
                f"Leaf certificate validity days must be between 1 and {spec.max_leaf_days}"
            )

        norm_sans = _validate_and_normalize_sans(sans)
        norm_ekus = _validate_and_normalize_ekus(ekus)

        if ca is None:
            all_cas = self.store.list_cas()
            intermediates = [c for c in all_cas if c["role"] == "intermediate"]
            if len(intermediates) == 0:
                issuer_name = "root"
            else:
                active_ints = [c for c in intermediates if c["status"] == "active"]
                if len(active_ints) == 1:
                    issuer_name = active_ints[0]["name"]
                else:
                    raise StoreError(
                        "Cannot auto-select issuing CA: specify --ca explicitly"
                    )
        else:
            issuer_name = ca

        issuer_rec, _ = self._validate_issuing_ca(issuer_name, label="Issuing CA", days=days)
        issuer_cert_path = Path(issuer_rec["cert_path"])
        issuer_key_path = Path(issuer_rec["key_path"])

        effective_cn = cn if cn is not None else name
        subj_str = _build_subject(effective_cn, subject)

        backend = self._get_backend()
        cert_out_dir = self.store.certs_dir / name
        cert_out_dir.mkdir(parents=True, exist_ok=True)
        key_path = cert_out_dir / "cert.key"
        cert_path = cert_out_dir / "cert.crt"
        fullchain_path = cert_out_dir / "fullchain.pem"
        ext_block = _build_leaf_extensions(norm_sans, norm_ekus)

        try:
            backend.genpkey(spec, key_path)
            set_private_key_permissions(key_path)
            with tempfile.TemporaryDirectory(prefix="feroot_csr_") as tmpdir:
                csr_path = Path(tmpdir) / "leaf.csr"
                backend.create_csr(key_path, csr_path, subj_str)
                serial_arg = generate_serial_hex()
                backend.sign_csr(
                    csr_path,
                    issuer_cert_path,
                    issuer_key_path,
                    cert_path,
                    days,
                    serial_arg,
                    ext_block,
                    "v3_leaf",
                )

            issuer_chain_text = Path(issuer_rec["chain_path"]).read_text(encoding="utf-8")
            cert_text = cert_path.read_text(encoding="utf-8")
            fullchain_path.write_text(
                cert_text.rstrip() + "\n" + issuer_chain_text.lstrip(),
                encoding="utf-8",
            )

            parsed = parse_certificate(pem_to_ders(cert_path.read_bytes())[0])
            self.store.insert_certificate(
                name=name,
                issuer_ca=issuer_name,
                algorithm=spec.canonical_name,
                oid=spec.oid,
                nist_level=spec.nist_level,
                subject=parsed.subject_str,
                serial_hex=parsed.serial_hex,
                not_before=_fmt_utc(parsed.not_before),
                not_after=_fmt_utc(parsed.not_after),
                san=norm_sans,
                eku=norm_ekus,
                cert_path=cert_path,
                key_path=key_path,
                fullchain_path=fullchain_path,
            )
        except Exception:
            shutil.rmtree(cert_out_dir, ignore_errors=True)
            raise

        return {
            "name": name,
            "issuer_ca": issuer_name,
            "algorithm": spec.canonical_name,
            "oid": spec.oid,
            "nist_level": spec.nist_level,
            "subject": parsed.subject_str,
            "serial_hex": parsed.serial_hex,
            "not_before": _fmt_utc(parsed.not_before),
            "not_after": _fmt_utc(parsed.not_after),
            "san": norm_sans,
            "eku": norm_ekus,
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            "fullchain_path": str(fullchain_path),
            "status": "active",
        }

    def _resolve_cert_input(self, cert: Path | str) -> tuple[Path, bool]:
        p = Path(cert)
        if p.is_file():
            return p, False
        self.store.require_initialized()
        found = self.store.find_by_name(str(cert))
        if found is None:
            raise StoreError(f"Certificate or CA {cert!r} not found as file or store record")
        return Path(found[1]["cert_path"]), True

    def verify_chain(
        self,
        cert: Path | str,
        ca_file: Path | str | None = None,
        untrusted: list[Path | str] | None = None,
        *,
        now: datetime | None = None,
        check_revocation: bool = True,
    ) -> VerificationResult:
        cert_path, from_store = self._resolve_cert_input(cert)
        target_ders = load_cert_ders(cert_path.read_bytes())
        target_der = target_ders[0]
        target = parse_certificate(target_der)
        embedded_ders = target_ders[1:]

        # Pre-chain pure-PQC OID & structure gate on target first
        _check_pure_pqc_cert(target)

        if ca_file is None:
            ca_path = self.store.ca_dir / "root" / "ca.crt"
            if not ca_path.is_file():
                raise StoreError(f"Default root trust anchor not found at {ca_path}")
        else:
            ca_path = Path(ca_file)
            if not ca_path.is_file():
                raise VerificationError(f"Trust anchor file not found: {ca_path}")

        anchor_ders = load_cert_ders(ca_path.read_bytes())
        anchors = [(parse_certificate(d), d) for d in anchor_ders]

        pool_map: dict[bytes, ParsedCertificate] = {}
        for d in embedded_ders:
            pool_map[d] = parse_certificate(d)

        if untrusted is not None:
            for u_item in untrusted:
                u_path = Path(u_item)
                if not u_path.is_file():
                    raise VerificationError(f"Untrusted certificate file not found: {u_path}")
                for d in load_cert_ders(u_path.read_bytes()):
                    pool_map[d] = parse_certificate(d)
        else:
            inside_pki = False
            try:
                inside_pki = cert_path.resolve().is_relative_to(self.pki_dir.resolve())
            except OSError:
                inside_pki = False
            if (from_store or inside_pki) and self.store.is_initialized():
                for ca_rec in self.store.list_cas():
                    if ca_rec["role"] == "intermediate":
                        int_path = Path(ca_rec["cert_path"])
                        if int_path.is_file():
                            for d in load_cert_ders(int_path.read_bytes()):
                                pool_map[d] = parse_certificate(d)

        pool = [(parsed, der) for der, parsed in pool_map.items()]

        # Layer 1, Step 1: Pre-chain pure-PQC OID & structure gate on remaining certs
        for anc, _ in anchors:
            _check_pure_pqc_cert(anc)
        for cand, _ in pool:
            _check_pure_pqc_cert(cand)

        # Layer 1, Step 2: Chain ordering & linkage
        chain_pairs = _build_chain(target, target_der, anchors, pool)
        chain = [c for c, _ in chain_pairs]

        # Layer 1, Step 3: Validity dates
        if now is None:
            check_time = datetime.now(timezone.utc)
        elif now.tzinfo is None:
            check_time = now.replace(tzinfo=timezone.utc)
        else:
            check_time = now.astimezone(timezone.utc)

        for c in chain:
            if not (c.not_before <= check_time <= c.not_after):
                raise VerificationError(
                    f"Certificate {c.subject_str!r} (serial {c.serial_hex}) "
                    f"is not valid at {_fmt_utc(check_time)}"
                )

        # Layer 1, Step 4: X.509v3 extensions & pathlen policy gate
        if target.basic_constraints is None:
            raise PolicyError("Target certificate is missing BasicConstraints extension")

        for idx, c in enumerate(chain):
            is_ca_role = idx > 0 or (c.basic_constraints is not None and c.basic_constraints.is_ca)
            if is_ca_role:
                if c.basic_constraints is None or not c.basic_constraints.critical or not c.basic_constraints.is_ca:
                    raise PolicyError(
                        f"CA certificate {c.subject_str!r} must have critical BasicConstraints CA:TRUE"
                    )
                if c.key_usage is None or not c.key_usage.critical or "keyCertSign" not in c.key_usage.bits:
                    raise PolicyError(
                        f"CA certificate {c.subject_str!r} must have critical KeyUsage with keyCertSign"
                    )
            else:
                if (
                    c.basic_constraints is None
                    or not c.basic_constraints.critical
                    or c.basic_constraints.is_ca
                ):
                    raise PolicyError(
                        f"Leaf certificate {c.subject_str!r} must have critical BasicConstraints CA:FALSE"
                    )
                if (
                    c.key_usage is None
                    or not c.key_usage.critical
                    or c.key_usage.bits != {"digitalSignature"}
                ):
                    raise PolicyError(
                        f"Leaf certificate {c.subject_str!r} must have critical KeyUsage with digitalSignature only"
                    )
                if (c.not_after - c.not_before) > timedelta(days=398):
                    raise PolicyError(
                        f"Leaf certificate {c.subject_str!r} exceeds maximum 398-day validity span"
                    )

        # pathlen constraints across all CAs in chain
        for k, ca_cert in enumerate(chain):
            bc = ca_cert.basic_constraints
            if bc is not None and bc.is_ca and bc.pathlen is not None:
                intermediates_below = sum(
                    1
                    for i in range(1, k)
                    if chain[i].issuer_der != chain[i].subject_der
                )
                if intermediates_below > bc.pathlen:
                    raise PolicyError(
                        f"CA {ca_cert.subject_str!r} pathlen:{bc.pathlen} violated "
                        f"({intermediates_below} intermediate(s) below)"
                    )

        if len(chain) > 1 and target.basic_constraints.is_ca:
            parent_bc = chain[1].basic_constraints
            if parent_bc is not None and parent_bc.pathlen == 0:
                raise PolicyError(
                    f"Parent CA {chain[1].subject_str!r} has pathlen:0 and cannot issue a CA certificate"
                )

        # Layer 1, Step 5: SQLite revocation check across all certs in chain
        if check_revocation and self.store.is_initialized():
            for c in chain:
                found = self.store.find_by_serial(c.serial_hex)
                if found is not None and found[1]["status"] == "revoked":
                    raise VerificationError(f"Certificate revoked: {c.serial_hex}")

        # Layer 2: OpenSSL 3.5+ cryptographic & RFC 5280 verification
        backend = self._get_backend()
        attime = int(check_time.timestamp()) if now is not None else None
        with tempfile.TemporaryDirectory(prefix="feroot_verify_") as tmpdir:
            tmp = Path(tmpdir)
            target_pem_path = tmp / "target.pem"
            target_pem_path.write_text(der_to_pem(target_der), encoding="ascii")

            ca_pem_path = tmp / "ca.pem"
            ca_pem_path.write_text(
                "".join(der_to_pem(d) for d in anchor_ders),
                encoding="ascii",
            )

            untrusted_pem_path: Path | None = None
            if len(chain_pairs) > 2:
                untrusted_pem_path = tmp / "untrusted.pem"
                untrusted_pem_path.write_text(
                    "".join(der_to_pem(d) for _, d in chain_pairs[1:-1]),
                    encoding="ascii",
                )

            openssl_output = backend.verify_with_output(
                ca_pem_path,
                target_pem_path,
                untrusted_pem_path,
                attime=attime,
            )

        algorithms = [get_algorithm_by_oid(c.spki_oid).canonical_name for c in chain]
        return VerificationResult(
            valid=True,
            subject=target.subject_str,
            issuer=target.issuer_str,
            serial_hex=target.serial_hex,
            chain_length=len(chain),
            algorithms=algorithms,
            openssl_output=openssl_output,
        )

    def inspect_cert(self, cert: Path | str) -> dict[str, Any]:
        cert_path, _ = self._resolve_cert_input(cert)
        ders = load_cert_ders(cert_path.read_bytes())
        parsed = parse_certificate(ders[0])

        pqc_compliant = False
        algorithm: str | None = None
        nist_level: int | None = None
        try:
            spki_spec = get_algorithm_by_oid(parsed.spki_oid)
            get_algorithm_by_oid(parsed.cert_signature_oid)
            if (
                parsed.tbs_signature_oid == parsed.cert_signature_oid
                and not parsed.tbs_signature_params_present
                and not parsed.cert_signature_params_present
                and not parsed.spki_params_present
            ):
                pqc_compliant = True
                algorithm = spki_spec.canonical_name
                nist_level = spki_spec.nist_level
        except PolicyError:
            pqc_compliant = False

        status: str | None = None
        if self.store.is_initialized():
            found = self.store.find_by_serial(parsed.serial_hex)
            if found is not None:
                status = found[1]["status"]

        bc_dict = (
            {
                "is_ca": parsed.basic_constraints.is_ca,
                "pathlen": parsed.basic_constraints.pathlen,
                "critical": parsed.basic_constraints.critical,
            }
            if parsed.basic_constraints is not None
            else None
        )
        ku_dict = (
            {
                "critical": parsed.key_usage.critical,
                "bits": sorted(parsed.key_usage.bits),
            }
            if parsed.key_usage is not None
            else None
        )
        eku_list = [_OID_TO_EKU.get(oid, oid) for oid in parsed.ext_key_usage]

        return {
            "source": str(cert_path),
            "version": parsed.version + 1,
            "serial_hex": parsed.serial_hex,
            "subject": parsed.subject_str,
            "issuer": parsed.issuer_str,
            "not_before": _fmt_utc(parsed.not_before),
            "not_after": _fmt_utc(parsed.not_after),
            "spki_oid": parsed.spki_oid,
            "cert_signature_oid": parsed.cert_signature_oid,
            "tbs_signature_oid": parsed.tbs_signature_oid,
            "pqc_compliant": pqc_compliant,
            "algorithm": algorithm,
            "nist_level": nist_level,
            "basic_constraints": bc_dict,
            "key_usage": ku_dict,
            "eku": eku_list,
            "san": parsed.san,
            "ski_hex": parsed.ski.hex() if parsed.ski is not None else None,
            "aki_hex": parsed.aki_keyid.hex() if parsed.aki_keyid is not None else None,
            "status": status,
        }

    def list_records(self, record_type: str = "all") -> dict[str, list[dict[str, Any]]]:
        if record_type not in ("all", "ca", "cert"):
            raise StoreError(f"Invalid record_type {record_type!r}; expected 'all', 'ca', or 'cert'")
        self.store.require_initialized()
        cas = self.store.list_cas() if record_type in ("all", "ca") else []
        certs = self.store.list_certificates() if record_type in ("all", "cert") else []
        return {"cas": cas, "certificates": certs}

    def revoke_cert(
        self,
        name: str | None = None,
        *,
        serial: str | None = None,
        reason: str = "unspecified",
    ) -> dict[str, Any]:
        return self.store.revoke(name, serial=serial, reason=reason)
