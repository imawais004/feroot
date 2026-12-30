"""OpenSSL 3.5+ discovery, version gating, and subprocess wrappers."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from feroot.algorithms import AlgorithmSpec
from feroot.errors import OpenSslError, VerificationError

_VERSION_RE = re.compile(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", re.IGNORECASE)

_BASE_OPENSSL_CNF = """\
openssl_conf = openssl_init

[openssl_init]

[req]
distinguished_name = req_distinguished_name
prompt = no

[req_distinguished_name]
CN = feroot

[v3_root]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


@dataclass(frozen=True, slots=True)
class OpenSslInfo:
    binary: Path
    version: tuple[int, int, int]
    version_text: str


def parse_openssl_version(version_output: str) -> tuple[int, int, int]:
    """Parse 'OpenSSL X.Y.Z...' output and enforce version >= (3, 5, 0)."""
    match = _VERSION_RE.search(version_output or "")
    if not match:
        raise OpenSslError(f"Unable to parse OpenSSL version from: {version_output!r}")
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if ver < (3, 5, 0):
        raise OpenSslError(
            f"OpenSSL >= 3.5.0 is required for pure-PQC support; found {ver[0]}.{ver[1]}.{ver[2]}"
        )
    return ver


def _natural_sort_key(path: Path) -> tuple[tuple[int, int | str], ...]:
    parts = re.split(r"(\d+)", str(path).lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)


def _probe_binary(binary: Path) -> OpenSslInfo:
    with tempfile.TemporaryDirectory(prefix="feroot_ver_") as tmpdir:
        cnf_path = Path(tmpdir) / "openssl.cnf"
        cnf_path.write_text(_BASE_OPENSSL_CNF, encoding="ascii")
        env = os.environ.copy()
        env["OPENSSL_CONF"] = str(cnf_path)
        try:
            proc = subprocess.run(
                [str(binary), "version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=30,
                check=False,
            )
        except OSError as exc:
            raise OpenSslError(f"Failed to execute OpenSSL binary {binary}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise OpenSslError(f"Timed out executing OpenSSL binary {binary}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise OpenSslError(f"OpenSSL 'version' failed ({proc.returncode}): {detail}")

    out_text = proc.stdout.strip()
    ver = parse_openssl_version(out_text)
    return OpenSslInfo(binary=binary, version=ver, version_text=out_text)


def discover_openssl(explicit_bin: str | Path | None = None) -> OpenSslInfo:
    """Discover OpenSSL >= 3.5.0 binary following SPEC discovery precedence."""
    if explicit_bin is not None:
        candidate = Path(explicit_bin)
        if not candidate.is_file():
            raise OpenSslError(f"Explicit OpenSSL binary does not exist: {candidate}")
        return _probe_binary(candidate)

    env_bin = os.environ.get("OPENSSL_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            raise OpenSslError(f"OPENSSL_BIN does not point to an existing file: {candidate}")
        return _probe_binary(candidate)

    env_dir = os.environ.get("OPENSSL_DIR", "").strip()
    if env_dir:
        base = Path(env_dir)
        for rel in (
            Path("bin") / "openssl.exe",
            Path("bin") / "openssl",
            Path("x64") / "bin" / "openssl.exe",
            Path("openssl.exe"),
            Path("openssl"),
        ):
            cand = base / rel
            if cand.is_file():
                return _probe_binary(cand)
        raise OpenSslError(f"OPENSSL_DIR does not contain an openssl binary: {base}")

    last_error: OpenSslError | None = None
    auto_candidates: list[Path] = []

    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        lad_path = Path(local_app_data)
        if lad_path.is_dir():
            auto_candidates.extend(
                sorted(
                    (p for p in lad_path.glob("OpenSSL-3.5*/x64/bin/openssl.exe") if p.is_file()),
                    key=_natural_sort_key,
                    reverse=True,
                )
            )

    program_files = os.environ.get("ProgramFiles", "").strip()
    if program_files:
        pf_path = Path(program_files)
        if pf_path.is_dir():
            auto_candidates.extend(
                sorted(
                    (p for p in pf_path.glob("OpenSSL*/bin/openssl.exe") if p.is_file()),
                    key=_natural_sort_key,
                    reverse=True,
                )
            )

    for exe_name in ("openssl", "openssl.exe"):
        found = shutil.which(exe_name)
        if found:
            cand = Path(found)
            if cand.is_file():
                auto_candidates.append(cand)

    seen: set[Path] = set()
    for cand in auto_candidates:
        resolved = cand.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            return _probe_binary(cand)
        except OpenSslError as exc:
            last_error = exc

    if last_error is not None:
        raise last_error

    raise OpenSslError(
        "Unable to locate OpenSSL >= 3.5.0. Set OPENSSL_BIN, OPENSSL_DIR, or add openssl to PATH."
    )


def generate_serial_hex() -> str:
    """Generate a positive 159-bit random serial formatted as 0x<40_hex_chars>."""
    while True:
        buf = bytearray(secrets.token_bytes(20))
        buf[0] &= 0x7F
        if int.from_bytes(buf, "big") > 0:
            return f"0x{bytes(buf).hex()}"


class OpenSslBackend:
    """Subprocess wrapper around OpenSSL 3.5+ CLI."""

    def __init__(self, explicit_bin: str | Path | None = None) -> None:
        self._info = discover_openssl(explicit_bin)

    @property
    def binary(self) -> Path:
        return self._info.binary

    @property
    def version_text(self) -> str:
        return self._info.version_text

    def version(self) -> tuple[int, int, int]:
        return self._info.version

    def _run(
        self,
        args: list[str],
        *,
        cnf_content: str = _BASE_OPENSSL_CNF,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="feroot_ossl_") as tmpdir:
            cnf_path = Path(tmpdir) / "openssl.cnf"
            cnf_path.write_text(cnf_content, encoding="utf-8")
            env = os.environ.copy()
            env["OPENSSL_CONF"] = str(cnf_path)
            try:
                return subprocess.run(
                    [str(self._info.binary), *args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=60,
                    check=False,
                )
            except OSError as exc:
                raise OpenSslError(f"Failed to execute OpenSSL: {exc}") from exc
            except subprocess.TimeoutExpired as exc:
                raise OpenSslError("OpenSSL command timed out") from exc

    def _run_with_cnf(
        self,
        args_builder: Callable[[Path, Path], list[str]],
        *,
        cnf_content: str = _BASE_OPENSSL_CNF,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="feroot_ossl_") as tmpdir:
            cnf_path = Path(tmpdir) / "openssl.cnf"
            cnf_path.write_text(cnf_content, encoding="utf-8")
            env = os.environ.copy()
            env["OPENSSL_CONF"] = str(cnf_path)
            args = args_builder(cnf_path, Path(tmpdir))
            try:
                return subprocess.run(
                    [str(self._info.binary), *args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=60,
                    check=False,
                )
            except OSError as exc:
                raise OpenSslError(f"Failed to execute OpenSSL: {exc}") from exc
            except subprocess.TimeoutExpired as exc:
                raise OpenSslError("OpenSSL command timed out") from exc

    def genpkey(self, algorithm: AlgorithmSpec, out_key: Path) -> None:
        proc = self._run(["genpkey", "-algorithm", algorithm.openssl_name, "-out", str(out_key)])
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise OpenSslError(f"openssl genpkey failed ({proc.returncode}): {detail}")

    def create_self_signed_root(
        self,
        key_path: Path,
        out_cert: Path,
        subject: str,
        days: int,
        serial_hex: str,
    ) -> None:
        proc = self._run_with_cnf(
            lambda cnf, _tmp: [
                "req",
                "-new",
                "-x509",
                "-utf8",
                "-key",
                str(key_path),
                "-out",
                str(out_cert),
                "-days",
                str(days),
                "-subj",
                subject,
                "-set_serial",
                serial_hex,
                "-extensions",
                "v3_root",
                "-config",
                str(cnf),
            ],
            cnf_content=_BASE_OPENSSL_CNF,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise OpenSslError(f"openssl req -x509 failed ({proc.returncode}): {detail}")

    def create_csr(self, key_path: Path, out_csr: Path, subject: str) -> None:
        proc = self._run_with_cnf(
            lambda cnf, _tmp: [
                "req",
                "-new",
                "-utf8",
                "-key",
                str(key_path),
                "-out",
                str(out_csr),
                "-subj",
                subject,
                "-config",
                str(cnf),
            ],
            cnf_content=_BASE_OPENSSL_CNF,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise OpenSslError(f"openssl req failed ({proc.returncode}): {detail}")

    def sign_csr(
        self,
        csr_path: Path,
        ca_cert: Path,
        ca_key: Path,
        out_cert: Path,
        days: int,
        serial_hex: str,
        extensions_block: str,
        section_name: str,
    ) -> None:
        cnf_content = f"{_BASE_OPENSSL_CNF}\n{extensions_block}\n"
        proc = self._run_with_cnf(
            lambda cnf, _tmp: [
                "x509",
                "-req",
                "-in",
                str(csr_path),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-out",
                str(out_cert),
                "-days",
                str(days),
                "-set_serial",
                serial_hex,
                "-extfile",
                str(cnf),
                "-extensions",
                section_name,
            ],
            cnf_content=cnf_content,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise OpenSslError(f"openssl x509 -req failed ({proc.returncode}): {detail}")

    def verify_with_output(
        self,
        ca_file: Path,
        target_cert: Path,
        untrusted_file: Path | None = None,
        *,
        attime: int | None = None,
    ) -> str:
        args = ["verify", "-CAfile", str(ca_file)]
        if untrusted_file is not None:
            args.extend(["-untrusted", str(untrusted_file)])
        if attime is not None:
            if 0 <= attime <= 2147483647:
                args.extend(["-attime", str(attime)])
            else:
                args.append("-no_check_time")
        args.append(str(target_cert))

        proc = self._run(args)
        combined = "\n".join(part.strip() for part in (proc.stdout, proc.stderr) if part.strip())
        if proc.returncode != 0 or ": OK" not in proc.stdout:
            raise VerificationError(f"OpenSSL verification failed: {combined or 'unknown error'}")
        return proc.stdout.strip()

    def verify(
        self,
        ca_file: Path,
        target_cert: Path,
        untrusted_file: Path | None = None,
        *,
        attime: int | None = None,
    ) -> None:
        self.verify_with_output(ca_file, target_cert, untrusted_file, attime=attime)

    def x509_text(self, cert_path: Path) -> str:
        proc = self._run(["x509", "-in", str(cert_path), "-text", "-noout"])
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise OpenSslError(f"openssl x509 -text failed ({proc.returncode}): {detail}")
        return proc.stdout
