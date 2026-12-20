"""Command-line interface for feroot."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from feroot.errors import (
    Asn1Error,
    OpenSslError,
    PkiError,
    PolicyError,
    StoreError,
    VerificationError,
)
from feroot.pki import PkiManager, VerificationResult


def _build_parser() -> argparse.ArgumentParser:
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument(
        "--pki-dir",
        type=Path,
        default=Path("pki"),
        help="PKI state directory (default: ./pki)",
    )
    common_parser.add_argument(
        "--openssl-bin",
        type=Path,
        default=None,
        help="Explicit path to OpenSSL >= 3.5.0 binary",
    )
    common_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output to stdout",
    )

    parser = argparse.ArgumentParser(
        prog="feroot",
        description="Pure-PQC PKI CLI backed by OpenSSL 3.5+ and SQLite",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    init_p = subparsers.add_parser(
        "init",
        parents=[common_parser],
        help="Initialize PKI store and self-signed pure-PQC Root CA",
    )
    init_p.add_argument("--algorithm", default="slh-dsa-sha2-256s", help="Root CA algorithm")
    init_p.add_argument("--cn", default="feroot PQC Root CA", help="Root CA Common Name")
    init_p.add_argument("--subject", default=None, help="Full OpenSSL subject (overrides --cn)")
    init_p.add_argument("--days", type=int, default=7300, help="Root CA validity in days")
    init_p.add_argument(
        "--force",
        action="store_true",
        help="Reset existing PKI store before re-initializing",
    )

    # ca
    ca_p = subparsers.add_parser("ca", help="Manage intermediate CAs")
    ca_sub = ca_p.add_subparsers(dest="ca_command", required=True)
    ca_create_p = ca_sub.add_parser(
        "create",
        parents=[common_parser],
        help="Create an intermediate CA signed by an existing CA",
    )
    ca_create_p.add_argument("--name", required=True, help="Unique intermediate CA name")
    ca_create_p.add_argument("--algorithm", default="ml-dsa-65", help="Intermediate CA algorithm")
    ca_create_p.add_argument("--parent", default="root", help="Parent CA name (default: root)")
    ca_create_p.add_argument("--cn", default=None, help="Intermediate CA Common Name")
    ca_create_p.add_argument("--subject", default=None, help="Full OpenSSL subject")
    ca_create_p.add_argument("--days", type=int, default=3650, help="Validity in days")

    # issue
    issue_p = subparsers.add_parser(
        "issue",
        parents=[common_parser],
        help="Issue a pure-PQC leaf certificate",
    )
    issue_p.add_argument("--name", required=True, help="Unique certificate name")
    issue_p.add_argument("--ca", default=None, help="Issuing CA name")
    issue_p.add_argument("--algorithm", default="ml-dsa-65", help="Leaf certificate algorithm")
    issue_p.add_argument("--cn", default=None, help="Leaf Common Name (defaults to --name)")
    issue_p.add_argument("--subject", default=None, help="Full OpenSSL subject")
    issue_p.add_argument("--days", type=int, default=365, help="Validity in days (max 398)")
    issue_p.add_argument(
        "--san",
        action="append",
        default=None,
        help="SubjectAltName entry (dns:, ip:, email:, uri:)",
    )
    issue_p.add_argument(
        "--eku",
        action="append",
        default=None,
        help="ExtendedKeyUsage (server-auth, client-auth, code-signing, email-protection)",
    )

    # verify
    verify_p = subparsers.add_parser(
        "verify",
        parents=[common_parser],
        help="Verify certificate chain with pure-PQC policy and OpenSSL 3.5+",
    )
    verify_p.add_argument("cert", help="Certificate PEM/DER path or store record name")
    verify_p.add_argument("--ca-file", type=Path, default=None, help="Trust anchor PEM path")
    verify_p.add_argument(
        "--untrusted",
        action="append",
        type=Path,
        default=None,
        help="Intermediate CA PEM path (repeatable)",
    )
    verify_p.add_argument(
        "--no-revocation",
        action="store_true",
        help="Skip SQLite revocation check",
    )

    # inspect
    inspect_p = subparsers.add_parser(
        "inspect",
        parents=[common_parser],
        help="Inspect an X.509 v3 certificate without enforcing PQC policy",
    )
    inspect_p.add_argument("cert", help="Certificate PEM/DER path or store record name")

    # list
    list_p = subparsers.add_parser(
        "list",
        parents=[common_parser],
        help="List CAs and certificates in the PKI store",
    )
    list_p.add_argument(
        "--type",
        dest="record_type",
        choices=["all", "ca", "cert"],
        default="all",
        help="Record type to list (default: all)",
    )

    # revoke
    revoke_p = subparsers.add_parser(
        "revoke",
        parents=[common_parser],
        help="Revoke a certificate or intermediate CA in SQLite",
    )
    revoke_p.add_argument("name", nargs="?", default=None, help="Certificate or CA name")
    revoke_p.add_argument("--serial", default=None, help="Hex serial number to revoke")
    revoke_p.add_argument("--reason", default="unspecified", help="Revocation reason")

    return parser


def _exit_code_for_error(exc: Exception) -> int:
    if isinstance(exc, PolicyError):
        return 2
    if isinstance(exc, (VerificationError, Asn1Error)):
        return 3
    if isinstance(exc, OpenSslError):
        return 4
    if isinstance(exc, StoreError):
        return 5
    return 1


def _print_human(command: str, result: Any) -> None:
    if command == "init":
        print(
            f"Initialized Root CA '{result['name']}' ({result['algorithm']}, "
            f"NIST Level {result['nist_level']}, serial={result['serial_hex']})"
        )
        print(f"  Subject : {result['subject']}")
        print(f"  Valid   : {result['not_before']} .. {result['not_after']}")
        print(f"  Cert    : {result['cert_path']}")
    elif command == "ca create":
        print(
            f"Created Intermediate CA '{result['name']}' ({result['algorithm']}, "
            f"parent={result['parent_ca']}, serial={result['serial_hex']})"
        )
        print(f"  Subject : {result['subject']}")
        print(f"  Valid   : {result['not_before']} .. {result['not_after']}")
        print(f"  Chain   : {result['chain_path']}")
    elif command == "issue":
        print(
            f"Issued Certificate '{result['name']}' ({result['algorithm']}, "
            f"issuer={result['issuer_ca']}, serial={result['serial_hex']})"
        )
        print(f"  Subject   : {result['subject']}")
        print(f"  Valid     : {result['not_before']} .. {result['not_after']}")
        if result["san"]:
            print(f"  SAN       : {', '.join(result['san'])}")
        if result["eku"]:
            print(f"  EKU       : {', '.join(result['eku'])}")
        print(f"  Fullchain : {result['fullchain_path']}")
    elif command == "verify":
        assert isinstance(result, VerificationResult)
        print(
            f"Verified OK: {result.subject} (serial={result.serial_hex}, "
            f"chain_length={result.chain_length}, algorithms={','.join(result.algorithms)})"
        )
    elif command == "inspect":
        print(f"Certificate: {result['source']}")
        print(f"  Version       : v{result['version']}")
        print(f"  Serial        : {result['serial_hex']}")
        print(f"  Subject       : {result['subject']}")
        print(f"  Issuer        : {result['issuer']}")
        print(f"  Valid         : {result['not_before']} .. {result['not_after']}")
        print(
            f"  PQC Compliant : {result['pqc_compliant']}"
            + (f" ({result['algorithm']}, NIST L{result['nist_level']})" if result["algorithm"] else "")
        )
        print(f"  SPKI OID      : {result['spki_oid']}")
        print(f"  Sig OID       : {result['cert_signature_oid']}")
        if result["basic_constraints"] is not None:
            bc = result["basic_constraints"]
            print(f"  BasicConstr   : CA={bc['is_ca']}, pathlen={bc['pathlen']}, critical={bc['critical']}")
        if result["key_usage"] is not None:
            ku = result["key_usage"]
            print(f"  KeyUsage      : {', '.join(ku['bits'])} (critical={ku['critical']})")
        if result["san"]:
            print(f"  SAN           : {', '.join(result['san'])}")
        if result["eku"]:
            print(f"  EKU           : {', '.join(result['eku'])}")
        if result["status"] is not None:
            print(f"  Store Status  : {result['status']}")
    elif command == "list":
        cas = result["cas"]
        certs = result["certificates"]
        print(f"CAs ({len(cas)}):")
        for ca in cas:
            print(
                f"  - {ca['name']} [{ca['role']}] alg={ca['algorithm']} "
                f"status={ca['status']} serial={ca['serial_hex']}"
            )
        print(f"Certificates ({len(certs)}):")
        for c in certs:
            print(
                f"  - {c['name']} [issuer={c['issuer_ca']}] alg={c['algorithm']} "
                f"status={c['status']} serial={c['serial_hex']}"
            )
    elif command == "revoke":
        print(
            f"Revoked {result['kind']} '{result['name']}' "
            f"(serial={result['serial_hex']}, reason={result['revocation_reason']}, at={result['revoked_at']})"
        )


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    command = args.command
    if command == "ca":
        command = f"ca {args.ca_command}"

    use_json: bool = bool(args.json)
    try:
        mgr = PkiManager(pki_dir=args.pki_dir, openssl_bin=args.openssl_bin)
        if command == "init":
            result: Any = mgr.init_pki(
                algorithm=args.algorithm,
                cn=args.cn,
                subject=args.subject,
                days=args.days,
                force=args.force,
            )
        elif command == "ca create":
            result = mgr.create_intermediate_ca(
                name=args.name,
                algorithm=args.algorithm,
                parent=args.parent,
                cn=args.cn,
                subject=args.subject,
                days=args.days,
            )
        elif command == "issue":
            result = mgr.issue_leaf(
                name=args.name,
                ca=args.ca,
                algorithm=args.algorithm,
                cn=args.cn,
                subject=args.subject,
                days=args.days,
                sans=args.san,
                ekus=args.eku,
            )
        elif command == "verify":
            result = mgr.verify_chain(
                cert=args.cert,
                ca_file=args.ca_file,
                untrusted=args.untrusted,
                check_revocation=not args.no_revocation,
            )
        elif command == "inspect":
            result = mgr.inspect_cert(cert=args.cert)
        elif command == "list":
            result = mgr.list_records(record_type=args.record_type)
        elif command == "revoke":
            result = mgr.revoke_cert(
                name=args.name,
                serial=args.serial,
                reason=args.reason,
            )
        else:
            raise PkiError(f"Unknown command: {command}")

        if use_json:
            payload_res = asdict(result) if isinstance(result, VerificationResult) else result
            print(json.dumps({"ok": True, "command": command, "result": payload_res}, indent=2))
        else:
            _print_human(command, result)
        return 0
    except Exception as exc:
        code = _exit_code_for_error(exc)
        if use_json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": str(exc),
                        "error_type": type(exc).__name__,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Error [{type(exc).__name__}]: {exc}", file=sys.stderr)
        return code
