from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from feroot import (
    AlgorithmSpec,
    Asn1Error,
    OpenSslError,
    PkiError,
    PkiManager,
    PolicyError,
    StoreError,
    VerificationError,
    __version__,
)
from feroot.algorithms import get_algorithm, get_algorithm_by_oid, list_algorithms
from feroot.asn1 import (
    _decode_dir_string,
    _decode_oid,
    _parse_children,
    _parse_single,
    parse_certificate,
    pem_to_ders,
)
from feroot.cli import main as cli_main
from feroot.openssl import OpenSslBackend, OpenSslInfo, discover_openssl, parse_openssl_version
from feroot.pki import _escape_subj_val


def _find_openssl_bin() -> Path:
    env_bin = os.environ.get("OPENSSL_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p

    env_dir = os.environ.get("OPENSSL_DIR", "").strip()
    if env_dir:
        base = Path(env_dir)
        for rel in ("bin/openssl.exe", "bin/openssl", "x64/bin/openssl.exe", "openssl.exe", "openssl"):
            cand = base / rel
            if cand.is_file():
                return cand

    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        matches = sorted(
            Path(local_app_data).glob("OpenSSL-3.5*/x64/bin/openssl.exe"),
            reverse=True,
        )
        for cand in matches:
            if cand.is_file():
                return cand

    program_files = os.environ.get("ProgramFiles", "").strip()
    if program_files:
        matches = sorted(
            Path(program_files).glob("OpenSSL*/bin/openssl.exe"),
            reverse=True,
        )
        for cand in matches:
            if cand.is_file():
                return cand

    for name in ("openssl", "openssl.exe"):
        found = shutil.which(name)
        if found:
            return Path(found)

    raise RuntimeError("OpenSSL 3.5+ executable not found in test environment")


_MINIMAL_OPENSSL_CNF = """\
openssl_conf = openssl_init

[openssl_init]
oid_section = new_oids

[new_oids]

[req]
distinguished_name = req_dn
prompt = no

[req_dn]
CN = feroot test

[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


def _run_openssl(args: list[str], *, cnf_path: Path | None = None) -> subprocess.CompletedProcess[str]:
    openssl_bin = _find_openssl_bin()
    env = os.environ.copy()
    if cnf_path is not None:
        env["OPENSSL_CONF"] = str(cnf_path)
    return subprocess.run(
        [str(openssl_bin), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _tamper_last_pem_signature_byte(pem_path: Path, out_path: Path) -> Path:
    text = pem_path.read_text(encoding="utf-8")
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start_idx = text.index(begin) + len(begin)
    end_idx = text.index(end, start_idx)
    b64_body = "".join(text[start_idx:end_idx].split())
    der = bytearray(base64.b64decode(b64_body))
    # Last byte of an X.509 Certificate DER lies inside signatureValue BIT STRING.
    der[-1] ^= 0x01
    reencoded = base64.encodebytes(bytes(der)).decode("ascii")
    out_path.write_text(f"{begin}\n{reencoded}{end}\n", encoding="utf-8")
    return out_path


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        code = cli_main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestOpenSslAndAlgorithms(unittest.TestCase):
    def test_package_exports(self) -> None:
        self.assertEqual(__version__, "0.1.4")
        for exc_cls in (PolicyError, VerificationError, OpenSslError, StoreError, Asn1Error):
            self.assertTrue(issubclass(exc_cls, PkiError))

    def test_openssl_discovery_and_explicit_override(self) -> None:
        info = discover_openssl()
        self.assertIsNotNone(info)

        real_bin = _find_openssl_bin()
        info_explicit = discover_openssl(real_bin)
        self.assertIsNotNone(info_explicit)

        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "does-not-exist-openssl.exe"
            with self.assertRaises(OpenSslError):
                discover_openssl(missing)

            with patch.dict(os.environ, {"OPENSSL_BIN": str(missing)}):
                with self.assertRaises(OpenSslError):
                    discover_openssl()

                code, out, _ = _run_cli(["init", "--pki-dir", str(Path(tmpdir) / "pki"), "--json"])
                self.assertEqual(code, 4)
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error_type"], "OpenSslError")

    def test_openssl_dir_x64_bin_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_exe = Path(tmpdir) / "x64" / "bin" / "openssl.exe"
            fake_exe.parent.mkdir(parents=True, exist_ok=True)
            fake_exe.write_bytes(b"")

            with (
                patch.dict(os.environ, {"OPENSSL_BIN": "", "OPENSSL_DIR": tmpdir}),
                patch(
                    "feroot.openssl._probe_binary",
                    side_effect=lambda p: OpenSslInfo(
                        binary=p, version=(3, 5, 6), version_text="OpenSSL 3.5.6"
                    ),
                ) as mock_probe,
            ):
                info = discover_openssl()
                self.assertEqual(info.binary, fake_exe)
                mock_probe.assert_called_once_with(fake_exe)

            empty_dir = Path(tmpdir) / "empty"
            empty_dir.mkdir()
            with patch.dict(os.environ, {"OPENSSL_BIN": "", "OPENSSL_DIR": str(empty_dir)}):
                with self.assertRaises(OpenSslError):
                    discover_openssl()

    def test_openssl_version_gate(self) -> None:
        self.assertEqual(parse_openssl_version("OpenSSL 3.5.0"), (3, 5, 0))
        self.assertEqual(parse_openssl_version("OpenSSL 3.5.6 7 Apr 2026"), (3, 5, 6))
        self.assertEqual(parse_openssl_version("OpenSSL 3.6.1a 12 Jan 2027"), (3, 6, 1))

        for bad in (
            "OpenSSL 3.4.9 1 Jan 2025",
            "OpenSSL 3.0.13 30 Jan 2024",
            "OpenSSL 1.1.1w 11 Sep 2023",
            "LibreSSL 3.8.2",
            "invalid output",
        ):
            with self.subTest(version_output=bad):
                with self.assertRaises(OpenSslError):
                    parse_openssl_version(bad)

    def test_pure_pqc_allowlist_and_rejections(self) -> None:
        specs = list_algorithms()
        self.assertEqual(len(specs), 15)
        self.assertTrue(all(isinstance(s, AlgorithmSpec) for s in specs))

        expected_subset = {
            "ml-dsa-44": ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 2),
            "ml-dsa-65": ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 3),
            "ml-dsa-87": ("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 5),
            "slh-dsa-sha2-128s": ("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", 1),
            "slh-dsa-sha2-256s": ("SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", 5),
        }
        for name, (ossl_name, oid, level) in expected_subset.items():
            with self.subTest(algorithm=name):
                spec = get_algorithm(name)
                self.assertEqual(spec.openssl_name, ossl_name)
                self.assertEqual(spec.oid, oid)
                self.assertEqual(spec.nist_level, level)
                self.assertEqual(get_algorithm(f"  {ossl_name}  "), spec)
                self.assertEqual(get_algorithm_by_oid(oid), spec)

        for disallowed in (
            "",
            "rsa",
            "rsa-2048",
            "ecdsa",
            "p-256",
            "ed25519",
            "ml-kem-768",
            "x25519mlkem768",
            "ecdsa+ml-dsa-65",
        ):
            with self.subTest(disallowed=disallowed):
                with self.assertRaises(PolicyError):
                    get_algorithm(disallowed)

        for bad_oid in (
            "1.2.840.113549.1.1.11",  # sha256WithRSAEncryption
            "1.2.840.10045.4.3.2",    # ecdsa-with-SHA256
            "1.3.101.112",            # Ed25519
        ):
            with self.subTest(bad_oid=bad_oid):
                with self.assertRaises(PolicyError):
                    get_algorithm_by_oid(bad_oid)


class TestPurePqcHierarchyAndLifecycle(unittest.TestCase):
    def test_pure_pqc_keygen_and_leaf_issuance_across_algorithms(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir = Path(tmpdir) / "pki"
            mgr = PkiManager(pki_dir=pki_dir)
            root = mgr.init_pki(algorithm="ml-dsa-65", days=3650)
            root_oid = root["oid"]

            for alg in (
                "ml-dsa-44",
                "ml-dsa-65",
                "ml-dsa-87",
                "slh-dsa-sha2-128s",
                "slh-dsa-sha2-256s",
            ):
                with self.subTest(algorithm=alg):
                    leaf_name = f"svc-{alg}"
                    issued = mgr.issue_leaf(
                        name=leaf_name,
                        ca="root",
                        algorithm=alg,
                        sans=[f"dns:{leaf_name}.internal"],
                        ekus=["server-auth"],
                    )
                    self.assertEqual(issued["algorithm"], alg)
                    self.assertEqual(issued["status"], "active")
                    self.assertTrue(Path(issued["cert_path"]).is_file())
                    self.assertTrue(Path(issued["key_path"]).is_file())
                    self.assertTrue(Path(issued["fullchain_path"]).is_file())

                    inspected = mgr.inspect_cert(leaf_name)
                    self.assertTrue(inspected["pqc_compliant"])
                    self.assertEqual(inspected["algorithm"], alg)
                    self.assertEqual(inspected["spki_oid"], issued["oid"])
                    self.assertEqual(inspected["cert_signature_oid"], root_oid)
                    self.assertEqual(inspected["tbs_signature_oid"], root_oid)

                    verified = mgr.verify_chain(leaf_name)
                    self.assertTrue(verified.valid)
                    self.assertEqual(verified.chain_length, 2)

    def test_three_tier_hierarchy_and_openssl_crosscheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir = Path(tmpdir) / "pki"
            mgr = PkiManager(pki_dir=pki_dir)

            root = mgr.init_pki()
            self.assertEqual(root["role"], "root")
            self.assertEqual(root["algorithm"], "slh-dsa-sha2-256s")
            self.assertEqual(root["pathlen"], 1)
            self.assertEqual(root["status"], "active")

            inter = mgr.create_intermediate_ca(name="int-mldsa65")
            self.assertEqual(inter["role"], "intermediate")
            self.assertEqual(inter["parent_ca"], "root")
            self.assertEqual(inter["algorithm"], "ml-dsa-65")
            self.assertEqual(inter["pathlen"], 0)

            leaf = mgr.issue_leaf(
                name="api.internal",
                sans=[
                    "dns:api.internal",
                    "ip:127.0.0.1",
                    "email:ops@api.internal",
                    "uri:https://api.internal/health",
                ],
                ekus=["server-auth", "client-auth"],
            )
            self.assertEqual(leaf["issuer_ca"], "int-mldsa65")
            self.assertEqual(leaf["algorithm"], "ml-dsa-65")
            self.assertEqual(leaf["status"], "active")

            # Inspect root, intermediate, and leaf extensions
            root_info = mgr.inspect_cert("root")
            self.assertTrue(root_info["pqc_compliant"])
            self.assertEqual(root_info["basic_constraints"], {"is_ca": True, "pathlen": 1, "critical": True})
            self.assertTrue(root_info["key_usage"]["critical"])
            self.assertIn("keyCertSign", root_info["key_usage"]["bits"])
            self.assertIn("cRLSign", root_info["key_usage"]["bits"])
            self.assertIsNotNone(root_info["ski_hex"])
            self.assertEqual(root_info["ski_hex"], root_info["aki_hex"])

            int_info = mgr.inspect_cert("int-mldsa65")
            self.assertTrue(int_info["pqc_compliant"])
            self.assertEqual(int_info["basic_constraints"], {"is_ca": True, "pathlen": 0, "critical": True})
            self.assertTrue(int_info["key_usage"]["critical"])
            self.assertIn("keyCertSign", int_info["key_usage"]["bits"])
            self.assertEqual(int_info["aki_hex"], root_info["ski_hex"])

            leaf_info = mgr.inspect_cert("api.internal")
            self.assertTrue(leaf_info["pqc_compliant"])
            self.assertEqual(leaf_info["basic_constraints"], {"is_ca": False, "pathlen": None, "critical": True})
            self.assertTrue(leaf_info["key_usage"]["critical"])
            self.assertEqual(set(leaf_info["key_usage"]["bits"]), {"digitalSignature"})
            self.assertEqual(leaf_info["aki_hex"], int_info["ski_hex"])
            self.assertEqual(
                set(leaf_info["san"]),
                {
                    "dns:api.internal",
                    "ip:127.0.0.1",
                    "email:ops@api.internal",
                    "uri:https://api.internal/health",
                },
            )
            self.assertGreaterEqual(len(leaf_info["eku"]), 2)

            # Verify via PkiManager
            res = mgr.verify_chain("api.internal")
            self.assertTrue(res.valid)
            self.assertEqual(res.chain_length, 3)
            self.assertEqual(res.serial_hex, leaf["serial_hex"])
            lowered_algs = [a.lower() for a in res.algorithms]
            self.assertIn("slh-dsa-sha2-256s", lowered_algs)
            self.assertIn("ml-dsa-65", lowered_algs)

            # Verify SQLite persistence and schema invariants
            db_path = pki_dir / "pki.db"
            self.assertTrue(db_path.is_file())
            with contextlib.closing(sqlite3.connect(db_path)) as conn:
                ca_rows = conn.execute("SELECT name, role, serial_hex, status FROM cas").fetchall()
                cert_rows = conn.execute("SELECT name, issuer_ca, serial_hex, status FROM certificates").fetchall()
            self.assertEqual(len(ca_rows), 2)
            self.assertEqual(len(cert_rows), 1)
            self.assertEqual(cert_rows[0][1], "int-mldsa65")
            self.assertFalse(cert_rows[0][2].startswith("0x"))

            # Cross-check with OpenSSL CLI directly
            cnf_path = Path(tmpdir) / "openssl.cnf"
            cnf_path.write_text(_MINIMAL_OPENSSL_CNF, encoding="utf-8")

            verify_proc = _run_openssl(
                [
                    "verify",
                    "-CAfile",
                    root["cert_path"],
                    "-untrusted",
                    inter["cert_path"],
                    leaf["cert_path"],
                ],
                cnf_path=cnf_path,
            )
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr + verify_proc.stdout)
            self.assertIn(": OK", verify_proc.stdout)

            for cert_path, expected_alg in (
                (root["cert_path"], "SLH-DSA-SHA2-256s"),
                (inter["cert_path"], "ML-DSA-65"),
                (leaf["cert_path"], "ML-DSA-65"),
            ):
                x509_proc = _run_openssl(["x509", "-in", cert_path, "-text", "-noout"], cnf_path=cnf_path)
                self.assertEqual(x509_proc.returncode, 0, x509_proc.stderr)
                self.assertIn(expected_alg, x509_proc.stdout)

            # Also verify `openssl x509` text reflects SAN/EKU on leaf
            leaf_x509 = _run_openssl(["x509", "-in", leaf["cert_path"], "-text", "-noout"], cnf_path=cnf_path)
            self.assertIn("DNS:api.internal", leaf_x509.stdout)
            self.assertIn("127.0.0.1", leaf_x509.stdout)


class TestCliEndToEnd(unittest.TestCase):
    def test_cli_live_smoke_subprocess_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir = Path(tmpdir) / "pki"

            def run_sub(args: list[str]) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "feroot", *args, "--pki-dir", str(pki_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            p_init = run_sub(["init", "--json"])
            self.assertEqual(p_init.returncode, 0, p_init.stderr + p_init.stdout)
            init_json = json.loads(p_init.stdout)
            self.assertTrue(init_json["ok"])
            self.assertEqual(init_json["command"], "init")
            self.assertEqual(init_json["result"]["algorithm"], "slh-dsa-sha2-256s")

            p_ca = run_sub(["ca", "create", "--name", "int-1", "--json"])
            self.assertEqual(p_ca.returncode, 0, p_ca.stderr + p_ca.stdout)
            ca_json = json.loads(p_ca.stdout)
            self.assertTrue(ca_json["ok"])
            self.assertEqual(ca_json["result"]["pathlen"], 0)

            p_issue = run_sub(
                [
                    "issue",
                    "--name",
                    "web.internal",
                    "--ca",
                    "int-1",
                    "--san",
                    "dns:web.internal",
                    "--eku",
                    "server-auth",
                    "--json",
                ]
            )
            self.assertEqual(p_issue.returncode, 0, p_issue.stderr + p_issue.stdout)
            issue_json = json.loads(p_issue.stdout)
            self.assertTrue(issue_json["ok"])
            serial_hex = issue_json["result"]["serial_hex"]

            p_list = run_sub(["list", "--type", "all", "--json"])
            self.assertEqual(p_list.returncode, 0, p_list.stderr + p_list.stdout)
            list_json = json.loads(p_list.stdout)
            self.assertEqual(len(list_json["result"]["cas"]), 2)
            self.assertEqual(len(list_json["result"]["certificates"]), 1)

            p_inspect = run_sub(["inspect", "web.internal", "--json"])
            self.assertEqual(p_inspect.returncode, 0, p_inspect.stderr + p_inspect.stdout)
            inspect_json = json.loads(p_inspect.stdout)
            self.assertTrue(inspect_json["result"]["pqc_compliant"])
            self.assertEqual(inspect_json["result"]["serial_hex"], serial_hex)

            p_verify_ok = run_sub(["verify", "web.internal", "--json"])
            self.assertEqual(p_verify_ok.returncode, 0, p_verify_ok.stderr + p_verify_ok.stdout)
            verify_json = json.loads(p_verify_ok.stdout)
            self.assertTrue(verify_json["ok"])
            self.assertTrue(verify_json["result"]["valid"])

            p_revoke = run_sub(["revoke", "web.internal", "--reason", "keyCompromise", "--json"])
            self.assertEqual(p_revoke.returncode, 0, p_revoke.stderr + p_revoke.stdout)
            revoke_json = json.loads(p_revoke.stdout)
            self.assertEqual(revoke_json["result"]["status"], "revoked")

            p_verify_revoked = run_sub(["verify", "web.internal", "--json"])
            self.assertEqual(p_verify_revoked.returncode, 3, p_verify_revoked.stderr + p_verify_revoked.stdout)
            revoked_err = json.loads(p_verify_revoked.stdout)
            self.assertFalse(revoked_err["ok"])
            self.assertEqual(revoked_err["error_type"], "VerificationError")

            # Re-verify succeeds only when --no-revocation is explicitly passed
            p_verify_norev = run_sub(["verify", "web.internal", "--no-revocation"])
            self.assertEqual(p_verify_norev.returncode, 0, p_verify_norev.stderr + p_verify_norev.stdout)

    def test_cli_init_force_and_list_filters_and_serial_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir = Path(tmpdir) / "pki"

            code, _, _ = _run_cli(["init", "--pki-dir", str(pki_dir), "--algorithm", "ml-dsa-65"])
            self.assertEqual(code, 0)

            # Without --force, re-init fails with StoreError (exit 5)
            code_dup, out_dup, _ = _run_cli(["init", "--pki-dir", str(pki_dir), "--json"])
            self.assertEqual(code_dup, 5)
            self.assertEqual(json.loads(out_dup)["error_type"], "StoreError")

            code_ca, _, _ = _run_cli(["ca", "create", "--name", "int-a", "--pki-dir", str(pki_dir)])
            self.assertEqual(code_ca, 0)

            code_leaf, out_leaf, _ = _run_cli(["issue", "--name", "svc-a", "--pki-dir", str(pki_dir), "--json"])
            self.assertEqual(code_leaf, 0)
            serial_hex = json.loads(out_leaf)["result"]["serial_hex"]

            # List filters
            code_lc, out_lc, _ = _run_cli(["list", "--type", "cert", "--pki-dir", str(pki_dir), "--json"])
            self.assertEqual(code_lc, 0)
            lc_res = json.loads(out_lc)["result"]
            self.assertEqual(lc_res["cas"], [])
            self.assertEqual(len(lc_res["certificates"]), 1)

            code_lca, out_lca, _ = _run_cli(["list", "--type", "ca", "--pki-dir", str(pki_dir), "--json"])
            self.assertEqual(code_lca, 0)
            lca_res = json.loads(out_lca)["result"]
            self.assertEqual(lca_res["certificates"], [])
            self.assertEqual(len(lca_res["cas"]), 2)

            # Revoke by serial with 0x prefix and uppercase
            code_rev, out_rev, _ = _run_cli(
                ["revoke", "--serial", f"0x{serial_hex.upper()}", "--pki-dir", str(pki_dir), "--json"]
            )
            self.assertEqual(code_rev, 0)
            self.assertEqual(json.loads(out_rev)["result"]["status"], "revoked")

            # init --force cleanly resets even with existing child CAs/certs
            code_force, _, _ = _run_cli(["init", "--force", "--algorithm", "ml-dsa-65", "--pki-dir", str(pki_dir)])
            self.assertEqual(code_force, 0)
            code_after, out_after, _ = _run_cli(["list", "--pki-dir", str(pki_dir), "--json"])
            self.assertEqual(code_after, 0)
            after_res = json.loads(out_after)["result"]
            self.assertEqual(len(after_res["cas"]), 1)
            self.assertEqual(len(after_res["certificates"]), 0)

    def test_init_force_preserves_existing_pki_on_openssl_or_keygen_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir = Path(tmpdir) / "pki"
            mgr = PkiManager(pki_dir=pki_dir)
            mgr.init_pki(algorithm="ml-dsa-65", days=3650)
            mgr.create_intermediate_ca(name="int-a", algorithm="ml-dsa-65", days=1825)
            mgr.issue_leaf(name="svc-a", ca="int-a", algorithm="ml-dsa-65")

            orig_db = (pki_dir / "pki.db").read_bytes()
            orig_root_cert = (pki_dir / "ca" / "root" / "ca.crt").read_bytes()

            code, out, _ = _run_cli(
                [
                    "init",
                    "--force",
                    "--pki-dir",
                    str(pki_dir),
                    "--openssl-bin",
                    str(Path(tmpdir) / "missing-openssl.exe"),
                    "--json",
                ]
            )
            self.assertEqual(code, 4)
            self.assertEqual(json.loads(out)["error_type"], "OpenSslError")
            self.assertEqual((pki_dir / "pki.db").read_bytes(), orig_db)
            self.assertEqual((pki_dir / "ca" / "root" / "ca.crt").read_bytes(), orig_root_cert)
            self.assertTrue(mgr.verify_chain("svc-a").valid)
            records = mgr.list_records()
            self.assertEqual(len(records["cas"]), 2)
            self.assertEqual(len(records["certificates"]), 1)

            with patch.object(
                OpenSslBackend,
                "create_self_signed_root",
                side_effect=OpenSslError("simulated cert failure"),
            ):
                with self.assertRaises(OpenSslError):
                    mgr.init_pki(algorithm="ml-dsa-65", force=True)

            self.assertEqual((pki_dir / "pki.db").read_bytes(), orig_db)
            self.assertEqual((pki_dir / "ca" / "root" / "ca.crt").read_bytes(), orig_root_cert)
            self.assertTrue(mgr.verify_chain("svc-a").valid)

    def test_failed_initial_init_does_not_leak_empty_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # Subcase 1: OpenSSL failure before store initialization
            pki_a = Path(tmpdir) / "pki_a"
            mgr_a = PkiManager(pki_dir=pki_a)
            with patch.object(
                OpenSslBackend,
                "genpkey",
                side_effect=OpenSslError("simulated genpkey failure"),
            ):
                with self.assertRaises(OpenSslError):
                    mgr_a.init_pki(algorithm="ml-dsa-65")
            self.assertFalse((pki_a / "pki.db").exists())
            self.assertFalse((pki_a / "ca" / "root").exists())
            self.assertEqual(mgr_a.init_pki(algorithm="ml-dsa-65")["name"], "root")

            # Subcase 2: failure after ensure_schema during insert_ca
            pki_b = Path(tmpdir) / "pki_b"
            mgr_b = PkiManager(pki_dir=pki_b)
            with patch.object(
                mgr_b.store,
                "insert_ca",
                side_effect=StoreError("simulated db failure"),
            ):
                with self.assertRaises(StoreError):
                    mgr_b.init_pki(algorithm="ml-dsa-65")
            self.assertFalse((pki_b / "pki.db").exists())
            self.assertFalse((pki_b / "ca" / "root").exists())
            self.assertEqual(mgr_b.init_pki(algorithm="ml-dsa-65")["name"], "root")


class TestNegativePolicyAndVerification(unittest.TestCase):
    def _setup_three_tier(self, base_dir: Path) -> tuple[PkiManager, dict, dict, dict]:
        pki_dir = base_dir / "pki"
        mgr = PkiManager(pki_dir=pki_dir)
        root = mgr.init_pki(algorithm="ml-dsa-65", days=3650)
        inter = mgr.create_intermediate_ca(name="int-a", algorithm="ml-dsa-65", days=1825)
        leaf = mgr.issue_leaf(name="leaf-a", ca="int-a", algorithm="ml-dsa-65", days=365)
        return mgr, root, inter, leaf

    def test_tampered_leaf_and_intermediate_signatures_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, root, inter, leaf = self._setup_three_tier(base)

            tampered_leaf = _tamper_last_pem_signature_byte(Path(leaf["cert_path"]), base / "tampered_leaf.crt")
            with self.assertRaises(VerificationError):
                mgr.verify_chain(tampered_leaf, ca_file=root["cert_path"], untrusted=[inter["cert_path"]])

            code, out, _ = _run_cli(
                [
                    "verify",
                    str(tampered_leaf),
                    "--ca-file",
                    root["cert_path"],
                    "--untrusted",
                    inter["cert_path"],
                    "--pki-dir",
                    str(base / "pki"),
                    "--json",
                ]
            )
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(out)["error_type"], "VerificationError")

            tampered_inter = _tamper_last_pem_signature_byte(Path(inter["cert_path"]), base / "tampered_int.crt")
            with self.assertRaises(VerificationError):
                mgr.verify_chain(leaf["cert_path"], ca_file=root["cert_path"], untrusted=[tampered_inter])

    def test_wrong_trust_anchor_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr1, _, inter1, leaf1 = self._setup_three_tier(base / "one")
            mgr2 = PkiManager(pki_dir=base / "two" / "pki")
            other_root = mgr2.init_pki(algorithm="ml-dsa-65", cn="Other Root", days=3650)

            with self.assertRaises(VerificationError):
                mgr1.verify_chain(
                    leaf1["cert_path"],
                    ca_file=other_root["cert_path"],
                    untrusted=[inter1["cert_path"]],
                )

    def test_pathlen_zero_violation_internal_and_external(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, root, inter, _ = self._setup_three_tier(base)

            # 1) Policy blocks creating subordinate CA under pathlen:0 intermediate
            with self.assertRaises(PolicyError):
                mgr.create_intermediate_ca(name="sub-ca", parent="int-a", algorithm="ml-dsa-65", days=365)

            # 2) Externally signed subordinate CA under pathlen:0 intermediate rejected at verify_chain
            cnf_path = base / "openssl.cnf"
            cnf_path.write_text(_MINIMAL_OPENSSL_CNF, encoding="utf-8")

            sub_key = base / "sub_ca.key"
            sub_csr = base / "sub_ca.csr"
            sub_crt = base / "sub_ca.crt"
            for cmd in (
                ["genpkey", "-algorithm", "ML-DSA-65", "-out", str(sub_key)],
                ["req", "-new", "-key", str(sub_key), "-out", str(sub_csr), "-subj", "/CN=Rogue Sub CA", "-config", str(cnf_path)],
                [
                    "x509",
                    "-req",
                    "-in",
                    str(sub_csr),
                    "-CA",
                    inter["cert_path"],
                    "-CAkey",
                    inter["key_path"],
                    "-out",
                    str(sub_crt),
                    "-days",
                    "365",
                    "-set_serial",
                    "0x1234567890abcdef01",
                    "-extfile",
                    str(cnf_path),
                    "-extensions",
                    "v3_ca",
                ],
            ):
                proc = _run_openssl(cmd, cnf_path=cnf_path)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            with self.assertRaises(PolicyError):
                mgr.verify_chain(sub_crt, ca_file=root["cert_path"], untrusted=[inter["cert_path"]])

            # Also test leaf signed by that subordinate CA
            sub_leaf_key = base / "sub_leaf.key"
            sub_leaf_csr = base / "sub_leaf.csr"
            sub_leaf_crt = base / "sub_leaf.crt"
            for cmd in (
                ["genpkey", "-algorithm", "ML-DSA-65", "-out", str(sub_leaf_key)],
                ["req", "-new", "-key", str(sub_leaf_key), "-out", str(sub_leaf_csr), "-subj", "/CN=Rogue Leaf", "-config", str(cnf_path)],
                [
                    "x509",
                    "-req",
                    "-in",
                    str(sub_leaf_csr),
                    "-CA",
                    str(sub_crt),
                    "-CAkey",
                    str(sub_key),
                    "-out",
                    str(sub_leaf_crt),
                    "-days",
                    "30",
                    "-set_serial",
                    "0x1234567890abcdef02",
                    "-extfile",
                    str(cnf_path),
                    "-extensions",
                    "v3_leaf",
                ],
            ):
                proc = _run_openssl(cmd, cnf_path=cnf_path)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            with self.assertRaises(PolicyError):
                mgr.verify_chain(sub_leaf_crt, ca_file=root["cert_path"], untrusted=[sub_crt, inter["cert_path"]])

    def test_classical_rsa_and_ecdsa_rejected_by_policy_but_inspectable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, _, _, _ = self._setup_three_tier(base)
            cnf_path = base / "openssl.cnf"
            cnf_path.write_text(_MINIMAL_OPENSSL_CNF, encoding="utf-8")

            rsa_key = base / "rsa.key"
            rsa_crt = base / "rsa.crt"
            ec_key = base / "ec.key"
            ec_crt = base / "ec.crt"

            cmds = (
                ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(rsa_key)],
                [
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    str(rsa_key),
                    "-out",
                    str(rsa_crt),
                    "-days",
                    "30",
                    "-subj",
                    "/CN=Classical RSA",
                    "-sha256",
                    "-extensions",
                    "v3_leaf",
                    "-config",
                    str(cnf_path),
                ],
                ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(ec_key)],
                [
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    str(ec_key),
                    "-out",
                    str(ec_crt),
                    "-days",
                    "30",
                    "-subj",
                    "/CN=Classical ECDSA",
                    "-sha256",
                    "-extensions",
                    "v3_leaf",
                    "-config",
                    str(cnf_path),
                ],
            )
            for cmd in cmds:
                proc = _run_openssl(cmd, cnf_path=cnf_path)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            for label, cert_path in (("rsa", rsa_crt), ("ecdsa", ec_crt)):
                with self.subTest(classical=label):
                    info = mgr.inspect_cert(cert_path)
                    self.assertFalse(info["pqc_compliant"])
                    self.assertIsNone(info["algorithm"])
                    self.assertIsNone(info["nist_level"])
                    self.assertEqual(info["version"], 3)

                    with self.assertRaises(PolicyError):
                        mgr.verify_chain(cert_path, ca_file=cert_path)

                    code, out, _ = _run_cli(
                        [
                            "verify",
                            str(cert_path),
                            "--ca-file",
                            str(cert_path),
                            "--pki-dir",
                            str(base / "pki"),
                            "--json",
                        ]
                    )
                    self.assertEqual(code, 2)
                    self.assertEqual(json.loads(out)["error_type"], "PolicyError")

            # Also verify algorithm policy rejection on issuance/init/ca-create
            for bad_alg in ("rsa", "ecdsa", "ed25519", "x25519mlkem768"):
                with self.subTest(issuance_alg=bad_alg):
                    with self.assertRaises(PolicyError):
                        mgr.issue_leaf(name=f"bad-{bad_alg}", ca="int-a", algorithm=bad_alg)
                    with self.assertRaises(PolicyError):
                        mgr.create_intermediate_ca(name=f"bad-ca-{bad_alg}", algorithm=bad_alg)

            with self.assertRaises(PolicyError):
                PkiManager(pki_dir=base / "bad_init").init_pki(algorithm="ecdsa")

    def test_revoked_leaf_and_revoked_intermediate_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, _, _, leaf = self._setup_three_tier(base)

            # Revoke leaf -> verify_chain fails by name and by file path inside pki_dir
            mgr.revoke_cert("leaf-a", reason="superseded")
            with self.assertRaises(VerificationError):
                mgr.verify_chain("leaf-a")
            with self.assertRaises(VerificationError):
                mgr.verify_chain(leaf["cert_path"])

            # Issue second leaf under int-a, verify passes, then revoke int-a -> leaf fails
            leaf2 = mgr.issue_leaf(name="leaf-b", ca="int-a", algorithm="ml-dsa-65")
            self.assertTrue(mgr.verify_chain("leaf-b").valid)

            mgr.revoke_cert("int-a", reason="cACompromise")
            with self.assertRaises(VerificationError):
                mgr.verify_chain("leaf-b")
            with self.assertRaises(VerificationError):
                mgr.verify_chain(leaf2["cert_path"])

    def test_issuance_rejected_when_ancestor_ca_revoked_or_expired(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)

            # 1. Revoked root blocks issuance under intermediate (explicit, auto-selected, CLI)
            mgr, _, _, _ = self._setup_three_tier(base / "revoked")
            mgr.revoke_cert("root", reason="cACompromise")

            with self.assertRaisesRegex(PolicyError, "Ancestor CA 'root' is revoked"):
                mgr.issue_leaf(name="leaf-explicit", ca="int-a", algorithm="ml-dsa-65")

            with self.assertRaisesRegex(PolicyError, "Ancestor CA 'root' is revoked"):
                mgr.issue_leaf(name="leaf-auto", algorithm="ml-dsa-65")

            code, out, _ = _run_cli(
                [
                    "issue",
                    "--name",
                    "leaf-cli",
                    "--ca",
                    "int-a",
                    "--pki-dir",
                    str(base / "revoked" / "pki"),
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error_type"], "PolicyError")

            for leaf_name in ("leaf-explicit", "leaf-auto", "leaf-cli"):
                self.assertFalse((base / "revoked" / "pki" / "certs" / leaf_name).exists())
                self.assertIsNone(mgr.store.find_by_name(leaf_name))

            with self.assertRaisesRegex(PolicyError, "Parent CA 'root' is revoked"):
                mgr.create_intermediate_ca(name="int-after-revoke", algorithm="ml-dsa-65")

            # 2. Expired ancestor CA blocks issuance under still-valid intermediate
            mgr_exp = PkiManager(pki_dir=base / "expired" / "pki")
            root_exp = mgr_exp.init_pki(algorithm="ml-dsa-65", days=10)
            mgr_exp.create_intermediate_ca(name="int-a", algorithm="ml-dsa-65", days=5)
            # Re-sign root with 1-day validity to simulate a legacy store where an intermediate outlives its root.
            mgr_exp._get_backend().create_self_signed_root(
                Path(root_exp["key_path"]),
                Path(root_exp["cert_path"]),
                "/CN=feroot PQC Root CA/O=feroot",
                1,
                f"0x{root_exp['serial_hex']}",
            )
            with patch("feroot.pki.datetime") as mock_dt:
                mock_dt.now.return_value = datetime.now(timezone.utc) + timedelta(days=2)
                with self.assertRaisesRegex(PolicyError, "Ancestor CA 'root' is expired"):
                    mgr_exp.issue_leaf(name="leaf-expired-root", ca="int-a", algorithm="ml-dsa-65", days=1)

            # 3. Offline root tolerance & corrupt chain guards
            mgr_off, root_off, _, _ = self._setup_three_tier(base / "offline")
            Path(root_off["key_path"]).unlink()
            self.assertEqual(
                mgr_off.issue_leaf(name="leaf-offline-root", ca="int-a", algorithm="ml-dsa-65")["status"],
                "active",
            )

            Path(root_off["cert_path"]).unlink()
            with self.assertRaisesRegex(StoreError, "Ancestor CA 'root' certificate file is missing"):
                mgr_off.issue_leaf(name="leaf-missing-root-cert", ca="int-a", algorithm="ml-dsa-65")

            with contextlib.closing(sqlite3.connect(base / "offline" / "pki" / "pki.db")) as conn:
                conn.execute("UPDATE cas SET parent_ca = 'int-a' WHERE name = 'int-a'")
                conn.commit()
                with self.assertRaisesRegex(StoreError, "Cycle detected"):
                    mgr_off.issue_leaf(name="leaf-cycle", ca="int-a", algorithm="ml-dsa-65")

                conn.execute("UPDATE cas SET parent_ca = NULL WHERE name = 'int-a'")
                conn.commit()
                with self.assertRaisesRegex(StoreError, "no parent_ca link to root"):
                    mgr_off.issue_leaf(name="leaf-orphan", ca="int-a", algorithm="ml-dsa-65")

    def test_leaf_validity_limit_and_expired_or_not_yet_valid_dates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, root, inter, leaf = self._setup_three_tier(base)

            with self.assertRaises(PolicyError):
                mgr.issue_leaf(name="too-long", ca="int-a", algorithm="ml-dsa-65", days=399)
            with self.assertRaises(PolicyError):
                mgr.issue_leaf(name="zero-days", ca="int-a", algorithm="ml-dsa-65", days=0)

            # Externally signed PQC leaf with 450-day validity rejected at verify_chain
            cnf_path = base / "openssl.cnf"
            cnf_path.write_text(_MINIMAL_OPENSSL_CNF, encoding="utf-8")
            long_key = base / "long.key"
            long_csr = base / "long.csr"
            long_crt = base / "long.crt"
            for cmd in (
                ["genpkey", "-algorithm", "ML-DSA-65", "-out", str(long_key)],
                ["req", "-new", "-key", str(long_key), "-out", str(long_csr), "-subj", "/CN=Long Leaf", "-config", str(cnf_path)],
                [
                    "x509",
                    "-req",
                    "-in",
                    str(long_csr),
                    "-CA",
                    inter["cert_path"],
                    "-CAkey",
                    inter["key_path"],
                    "-out",
                    str(long_crt),
                    "-days",
                    "450",
                    "-set_serial",
                    "0x1234567890abcdef03",
                    "-extfile",
                    str(cnf_path),
                    "-extensions",
                    "v3_leaf",
                ],
            ):
                proc = _run_openssl(cmd, cnf_path=cnf_path)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            with self.assertRaises(PolicyError):
                mgr.verify_chain(long_crt, ca_file=root["cert_path"], untrusted=[inter["cert_path"]])

            # Expired and not-yet-valid checks via `now`
            not_before = datetime.fromisoformat(leaf["not_before"].replace("Z", "+00:00"))
            not_after = datetime.fromisoformat(leaf["not_after"].replace("Z", "+00:00"))
            if not_before.tzinfo is None:
                not_before = not_before.replace(tzinfo=timezone.utc)
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=timezone.utc)

            self.assertTrue(mgr.verify_chain("leaf-a", now=not_before + timedelta(minutes=5)).valid)
            with self.assertRaises(VerificationError):
                mgr.verify_chain("leaf-a", now=not_before - timedelta(minutes=5))
            with self.assertRaises(VerificationError):
                mgr.verify_chain("leaf-a", now=not_after + timedelta(minutes=5))

    def test_child_validity_cannot_exceed_signing_ca_expiration(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            pki_dir = base / "pki"
            mgr = PkiManager(pki_dir=pki_dir)
            root = mgr.init_pki(algorithm="ml-dsa-65", days=30)

            # Intermediate > Root
            for bad_name, bad_days in (("int-too-long-default", 3650), ("int-too-long-edge", 31)):
                with self.assertRaisesRegex(PolicyError, "Parent CA 'root' expiration"):
                    mgr.create_intermediate_ca(name=bad_name, algorithm="ml-dsa-65", days=bad_days)
                self.assertFalse((pki_dir / "ca" / bad_name).exists())
                self.assertIsNone(mgr.store.find_by_name(bad_name))
            mgr.create_intermediate_ca(name="int-short", algorithm="ml-dsa-65", days=20)

            # Leaf > Root directly
            with self.assertRaisesRegex(PolicyError, "Issuing CA 'root' expiration"):
                mgr.issue_leaf(name="leaf-over-root", ca="root", algorithm="ml-dsa-65", days=31)
            self.assertFalse((pki_dir / "certs" / "leaf-over-root").exists())
            self.assertIsNone(mgr.store.find_by_name("leaf-over-root"))
            mgr.issue_leaf(name="leaf-under-root", ca="root", algorithm="ml-dsa-65", days=20)

            # Leaf > Intermediate
            with self.assertRaisesRegex(PolicyError, "Issuing CA 'int-short' expiration"):
                mgr.issue_leaf(name="leaf-over-int", ca="int-short", algorithm="ml-dsa-65", days=21)
            self.assertFalse((pki_dir / "certs" / "leaf-over-int").exists())
            self.assertIsNone(mgr.store.find_by_name("leaf-over-int"))
            mgr.issue_leaf(name="leaf-under-int", ca="int-short", algorithm="ml-dsa-65", days=15)
            self.assertTrue(mgr.verify_chain("leaf-under-int").valid)

            # CLI checks
            for args in (
                ["ca", "create", "--name", "cli-int-long", "--days", "31", "--pki-dir", str(pki_dir), "--json"],
                [
                    "issue",
                    "--name",
                    "cli-leaf-long",
                    "--ca",
                    "int-short",
                    "--days",
                    "21",
                    "--pki-dir",
                    str(pki_dir),
                    "--json",
                ],
            ):
                code, out, _ = _run_cli(args)
                self.assertEqual(code, 2)
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error_type"], "PolicyError")

            # Ancestor CA expiration check
            mgr._get_backend().create_self_signed_root(
                Path(root["key_path"]),
                Path(root["cert_path"]),
                "/CN=feroot PQC Root CA/O=feroot",
                5,
                f"0x{root['serial_hex']}",
            )
            with self.assertRaisesRegex(PolicyError, "Ancestor CA 'root' expiration"):
                mgr.issue_leaf(name="leaf-over-ancestor", ca="int-short", algorithm="ml-dsa-65", days=10)
            self.assertFalse((pki_dir / "certs" / "leaf-over-ancestor").exists())
            self.assertIsNone(mgr.store.find_by_name("leaf-over-ancestor"))

    def test_store_and_san_eku_validation_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, _, _, _ = self._setup_three_tier(base)

            # Invalid SAN / EKU -> PolicyError
            for bad_san in ("badprefix:foo", "dns:", "ip:not-an-ip", "dns:a,b"):
                with self.subTest(bad_san=bad_san):
                    with self.assertRaises(PolicyError):
                        mgr.issue_leaf(name="bad-san-cert", ca="int-a", sans=[bad_san])

            with self.assertRaises(PolicyError):
                mgr.issue_leaf(name="bad-eku-cert", ca="int-a", ekus=["time-stamping"])

            # Reserved / invalid names and global uniqueness -> StoreError
            for bad_name in ("", ".", "..", "bad/name", "bad name"):
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(StoreError):
                        mgr.issue_leaf(name=bad_name, ca="int-a")

            with self.assertRaises(StoreError):
                mgr.create_intermediate_ca(name="root")
            with self.assertRaises(StoreError):
                mgr.issue_leaf(name="int-a", ca="int-a")  # collides with CA name
            with self.assertRaises(StoreError):
                mgr.create_intermediate_ca(name="leaf-a")  # collides with cert name

            # Revoke error cases -> StoreError
            with self.assertRaises(StoreError):
                mgr.revoke_cert()
            with self.assertRaises(StoreError):
                mgr.revoke_cert(serial="not-hex")
            with self.assertRaises(StoreError):
                mgr.revoke_cert(name="leaf-a", serial="deadbeef")

            # Multiple active intermediates require explicit --ca
            mgr.create_intermediate_ca(name="int-b", algorithm="ml-dsa-65", days=1825)
            with self.assertRaises(StoreError):
                mgr.issue_leaf(name="ambiguous-leaf")

    def test_leaf_key_usage_extra_bits_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr = PkiManager(pki_dir=base / "pki")
            root = mgr.init_pki(algorithm="ml-dsa-65", days=3650)

            cnf_path = base / "openssl.cnf"
            cnf_path.write_text(
                _MINIMAL_OPENSSL_CNF
                + "\n[v3_leaf_extra_ku]\n"
                + "basicConstraints = critical, CA:FALSE\n"
                + "keyUsage = critical, digitalSignature, keyEncipherment\n"
                + "subjectKeyIdentifier = hash\n"
                + "authorityKeyIdentifier = keyid:always\n",
                encoding="utf-8",
            )
            key_path = base / "extra_ku.key"
            csr_path = base / "extra_ku.csr"
            crt_path = base / "extra_ku.crt"
            for cmd in (
                ["genpkey", "-algorithm", "ML-DSA-65", "-out", str(key_path)],
                [
                    "req",
                    "-new",
                    "-key",
                    str(key_path),
                    "-out",
                    str(csr_path),
                    "-subj",
                    "/CN=Extra KU Leaf",
                    "-config",
                    str(cnf_path),
                ],
                [
                    "x509",
                    "-req",
                    "-in",
                    str(csr_path),
                    "-CA",
                    root["cert_path"],
                    "-CAkey",
                    root["key_path"],
                    "-out",
                    str(crt_path),
                    "-days",
                    "90",
                    "-set_serial",
                    "0x1234567890abcdef10",
                    "-extfile",
                    str(cnf_path),
                    "-extensions",
                    "v3_leaf_extra_ku",
                ],
            ):
                proc = _run_openssl(cmd, cnf_path=cnf_path)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            with self.assertRaises(PolicyError):
                mgr.verify_chain(crt_path, ca_file=root["cert_path"])

    def test_san_config_injection_expansion_and_comment_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            mgr, _, _, _ = self._setup_three_tier(base)

            risky_sans = (
                "uri:https://example.com/${ENV::OS}",
                "dns:bad$VAR.example.com",
                "uri:https://example.com/a#frag",
            )
            for idx, san in enumerate(risky_sans):
                with self.subTest(san=san):
                    cert_name = f"san-guard-{idx}"
                    try:
                        issued = mgr.issue_leaf(name=cert_name, ca="int-a", sans=[san])
                    except PolicyError:
                        # Clean policy rejection is expected and must not fail with OpenSslError.
                        continue
                    inspected = mgr.inspect_cert(cert_name)
                    self.assertEqual(inspected["san"], issued["san"])
                    self.assertEqual(inspected["san"], [san])

    def test_post_2038_validity_verify_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = PkiManager(pki_dir=Path(tmpdir) / "pki")
            mgr.init_pki(algorithm="ml-dsa-65", days=7300)

            res_2040 = mgr.verify_chain("root", now=datetime(2040, 1, 1, tzinfo=timezone.utc))
            self.assertTrue(res_2040.valid)

            with self.assertRaises(VerificationError):
                mgr.verify_chain("root", now=datetime(2055, 1, 1, tzinfo=timezone.utc))

    def test_cn_plus_and_special_chars_no_rdn_injection(self) -> None:
        self.assertEqual(_escape_subj_val("Acme+O=Evil"), r"Acme\+O=Evil")
        self.assertEqual(_escape_subj_val(r"A\B/C+D"), r"A\\B\/C\+D")

        def subject_rdns(cert_path: str | Path) -> list[list[tuple[str, str]]]:
            der = pem_to_ders(Path(cert_path).read_bytes())[0]
            parsed = parse_certificate(der)
            subj_node = _parse_single(parsed.subject_der)
            return [
                [
                    (_decode_oid(_parse_children(atv)[0]), _decode_dir_string(_parse_children(atv)[1]))
                    for atv in _parse_children(rdn)
                ]
                for rdn in _parse_children(subj_node)
            ]

        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = PkiManager(pki_dir=Path(tmpdir) / "pki")
            root = mgr.init_pki(algorithm="ml-dsa-65", cn="Root+O=Evil", days=3650)
            self.assertEqual(
                subject_rdns(root["cert_path"]),
                [[("2.5.4.3", "Root+O=Evil")], [("2.5.4.10", "feroot")]],
            )

            for cert_name, cn_val in (
                ("cn-plus-inject", "Acme+O=Evil"),
                ("cn-plus-trunc", "Acme+Labs"),
                ("cn-special-combo", "A/B\\+C++"),
            ):
                with self.subTest(cn=cn_val):
                    issued = mgr.issue_leaf(
                        name=cert_name,
                        ca="root",
                        algorithm="ml-dsa-65",
                        cn=cn_val,
                    )
                    self.assertEqual(
                        subject_rdns(issued["cert_path"]),
                        [[("2.5.4.3", cn_val)], [("2.5.4.10", "feroot")]],
                    )
                    self.assertTrue(mgr.verify_chain(cert_name).valid)


if __name__ == "__main__":
    unittest.main()
