"""Deterministic randomized/fuzz and pathological-input tests for feroot.asn1."""

from __future__ import annotations

import base64
import random
import unittest

from feroot.asn1 import (
    OID_AKI,
    OID_BASIC_CONSTRAINTS,
    OID_EXT_KEY_USAGE,
    OID_KEY_USAGE,
    OID_SAN,
    OID_SKI,
    ParsedCertificate,
    load_cert_ders,
    parse_certificate,
    pem_to_ders,
)
from feroot.errors import Asn1Error


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _encode_oid(oid: str) -> bytes:
    arcs = [int(part) for part in oid.split(".")]
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        if arc == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        while arc > 0:
            chunks.append(arc & 0x7F)
            arc >>= 7
        chunks.reverse()
        for pos, chunk in enumerate(chunks):
            out.append(chunk | (0x80 if pos < len(chunks) - 1 else 0))
    return _tlv(0x06, bytes(out))


def _ext(oid: str, value_der: bytes, *, critical: bool = False) -> bytes:
    parts = [_encode_oid(oid)]
    if critical:
        parts.append(_tlv(0x01, b"\xff"))
    parts.append(_tlv(0x04, value_der))
    return _seq(*parts)


def _build_name(cn: str, org: str) -> bytes:
    return _seq(
        _set(_seq(_encode_oid("2.5.4.3"), _tlv(0x0C, cn.encode("utf-8")))),
        _set(_seq(_encode_oid("2.5.4.10"), _tlv(0x13, org.encode("ascii")))),
    )


def _build_valid_sample_der(*, sig_oid_node: bytes | None = None) -> bytes:
    alg_id = _seq(sig_oid_node if sig_oid_node is not None else _encode_oid("2.16.840.1.101.3.4.3.18"))
    version = _tlv(0xA0, _tlv(0x02, b"\x02"))
    serial = _tlv(0x02, b"\x01\x23\x45")
    issuer = _build_name("fuzz-ca", "feroot")
    validity = _seq(
        _tlv(0x17, b"260101000000Z"),
        _tlv(0x18, b"20500101000000Z"),
    )
    subject = _build_name("fuzz-leaf", "feroot")
    spki = _seq(alg_id, _tlv(0x03, b"\x00\x01\x02\x03"))
    san_val = _seq(
        _tlv(0x82, b"api.internal"),
        _tlv(0x87, b"\x7f\x00\x00\x01"),
        _tlv(0x81, b"sec@example.com"),
        _tlv(0x86, b"https://example.com"),
    )
    extensions = _tlv(
        0xA3,
        _seq(
            _ext(OID_BASIC_CONSTRAINTS, _seq(_tlv(0x01, b"\x00")), critical=True),
            _ext(OID_KEY_USAGE, _tlv(0x03, b"\x07\x80"), critical=True),
            _ext(OID_EXT_KEY_USAGE, _seq(_encode_oid("1.3.6.1.5.5.7.3.1"))),
            _ext(OID_SAN, san_val),
            _ext(OID_SKI, _tlv(0x04, b"\xaa" * 20)),
            _ext(OID_AKI, _seq(_tlv(0x80, b"\xbb" * 20))),
        ),
    )
    tbs = _seq(version, serial, alg_id, issuer, validity, subject, spki, extensions)
    return _seq(tbs, alg_id, _tlv(0x03, b"\x00\xde\xad\xbe\xef"))


class TestAsn1Fuzz(unittest.TestCase):
    def test_synthetic_valid_der_parses(self) -> None:
        cert = parse_certificate(_build_valid_sample_der())
        self.assertEqual(cert.version, 2)
        self.assertEqual(cert.serial_hex, "12345")
        self.assertEqual(cert.spki_oid, "2.16.840.1.101.3.4.3.18")
        self.assertEqual(cert.san, ["dns:api.internal", "ip:127.0.0.1", "email:sec@example.com", "uri:https://example.com"])
        self.assertEqual(cert.ext_key_usage, ["1.3.6.1.5.5.7.3.1"])
        self.assertEqual(cert.ski, b"\xaa" * 20)
        self.assertEqual(cert.aki_keyid, b"\xbb" * 20)

    def test_random_bytes_only_raise_asn1_error(self) -> None:
        rng = random.Random(0xFE2007)
        for _ in range(500):
            blob = rng.randbytes(rng.randint(0, 512))
            try:
                ders = load_cert_ders(blob)
                for der in ders:
                    result = parse_certificate(der)
                    self.assertIsInstance(result, ParsedCertificate)
            except Asn1Error:
                pass
            try:
                result = parse_certificate(blob)
                self.assertIsInstance(result, ParsedCertificate)
            except Asn1Error:
                pass

    def test_mutated_valid_der_only_raises_asn1_error_or_parses(self) -> None:
        base = _build_valid_sample_der()
        rng = random.Random(0xF0221)
        for _ in range(500):
            buf = bytearray(base)
            mode = rng.randrange(6)
            if mode == 0:
                # Single/multi-byte bit flips
                for _ in range(rng.randint(1, 4)):
                    idx = rng.randrange(len(buf))
                    buf[idx] ^= 1 << rng.randrange(8)
            elif mode == 1:
                # Random byte overwrites
                for _ in range(rng.randint(1, 5)):
                    buf[rng.randrange(len(buf))] = rng.randrange(256)
            elif mode == 2:
                # Truncation
                del buf[rng.randrange(len(buf)) :]
            elif mode == 3:
                # Insertion
                pos = rng.randrange(len(buf) + 1)
                buf[pos:pos] = rng.randbytes(rng.randint(1, 16))
            elif mode == 4:
                # Deletion slice
                start = rng.randrange(len(buf))
                end = min(len(buf), start + rng.randint(1, 16))
                del buf[start:end]
            else:
                # Trailing bytes or length-octet corruption
                if rng.randrange(2) == 0:
                    buf.extend(rng.randbytes(rng.randint(1, 32)))
                else:
                    buf[1] = rng.randrange(256)
            try:
                result = parse_certificate(bytes(buf))
                self.assertIsInstance(result, ParsedCertificate)
            except Asn1Error:
                pass

    def test_pathological_der_structures(self) -> None:
        nested = b""
        for _ in range(1500):
            nested = _seq(nested)

        oversized_oid = _build_valid_sample_der(sig_oid_node=_tlv(0x06, b"\x2b" + b"\x81" * 2000 + b"\x01"))

        cases = [
            b"\x30\x80\x00\x00",  # Indefinite length
            b"\x30\x81\x01\x00",  # Non-canonical long-form length for short value
            b"\x30\x82\x00\x80" + b"\x00" * 128,  # Non-canonical leading zero in length
            b"\x30\x84\xff\xff\xff\xff",  # Massive 32-bit length header
            b"\x30\xfe" + b"\xff" * 126,  # Massive 126-byte length header
            nested,  # Deeply nested SEQUENCEs
            oversized_oid,  # Oversized base-128 OID subidentifier
            b"\x1f\x80\x01\x00",  # Non-canonical high-tag-number
            b"\x1f\x81",  # Truncated high-tag-number
        ]
        for payload in cases:
            with self.subTest(prefix=payload[:8].hex(), length=len(payload)):
                with self.assertRaises(Asn1Error):
                    parse_certificate(payload)

    def test_malformed_pem_fuzz(self) -> None:
        rng = random.Random(0xBEEF42)
        header = b"-----BEGIN CERTIFICATE-----\n"
        footer = b"\n-----END CERTIFICATE-----\n"
        for idx in range(200):
            mode = idx % 4
            if mode == 0:
                payload = header + footer
            elif mode == 1:
                payload = header + rng.randbytes(rng.randint(1, 128)) + footer
            elif mode == 2:
                b64 = base64.b64encode(rng.randbytes(rng.randint(1, 64)))
                payload = header + b64[: max(1, len(b64) - 1)] + b"!" + footer
            else:
                payload = rng.randbytes(rng.randint(0, 64)) + header + rng.randbytes(rng.randint(0, 32))
            with self.assertRaises(Asn1Error):
                pem_to_ders(payload)
            if b"-----BEGIN CERTIFICATE-----" in payload:
                with self.assertRaises(Asn1Error):
                    load_cert_ders(payload)
