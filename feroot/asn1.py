"""Pure-Python ASN.1 DER parser and X.509 v3 certificate extractor."""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from feroot.errors import Asn1Error

_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n\s]+?)\s*-----END CERTIFICATE-----"
)

_OID_NAMES: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
}

_KEY_USAGE_BITS: tuple[str, ...] = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)

# Universal ASN.1 tag numbers
_TAG_BOOLEAN = 0x01
_TAG_INTEGER = 0x02
_TAG_BIT_STRING = 0x03
_TAG_OCTET_STRING = 0x04
_TAG_OID = 0x06
_TAG_UTF8_STRING = 0x0C
_TAG_SEQUENCE = 0x10
_TAG_SET = 0x11
_TAG_NUMERIC_STRING = 0x12
_TAG_PRINTABLE_STRING = 0x13
_TAG_T61_STRING = 0x14
_TAG_IA5_STRING = 0x16
_TAG_UTC_TIME = 0x17
_TAG_GENERALIZED_TIME = 0x18
_TAG_VISIBLE_STRING = 0x1A
_TAG_UNIVERSAL_STRING = 0x1C
_TAG_BMP_STRING = 0x1E

# Standard X.509 extension OIDs
OID_SKI = "2.5.29.14"
OID_KEY_USAGE = "2.5.29.15"
OID_SAN = "2.5.29.17"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_AKI = "2.5.29.35"
OID_EXT_KEY_USAGE = "2.5.29.37"


@dataclass(frozen=True, slots=True)
class DerNode:
    tag_class: int  # 0=universal, 1=application, 2=context-specific, 3=private
    constructed: bool
    tag_num: int
    value: bytes
    raw: bytes


@dataclass(frozen=True, slots=True)
class ParsedExtension:
    oid: str
    critical: bool
    value_bytes: bytes


@dataclass(frozen=True, slots=True)
class BasicConstraints:
    is_ca: bool
    pathlen: int | None
    critical: bool


@dataclass(frozen=True, slots=True)
class KeyUsage:
    critical: bool
    bits: set[str]


@dataclass(frozen=True, slots=True)
class ParsedCertificate:
    version: int
    serial_number: int
    serial_hex: str
    tbs_signature_oid: str
    cert_signature_oid: str
    tbs_signature_params_present: bool
    cert_signature_params_present: bool
    issuer_der: bytes
    issuer_str: str
    subject_der: bytes
    subject_str: str
    not_before: datetime
    not_after: datetime
    spki_oid: str
    spki_params_present: bool
    extensions: dict[str, ParsedExtension]
    basic_constraints: BasicConstraints | None
    key_usage: KeyUsage | None
    ext_key_usage: list[str]
    san: list[str]
    ski: bytes | None
    aki_keyid: bytes | None


def pem_to_ders(pem_bytes: bytes | str) -> list[bytes]:
    """Decode all PEM CERTIFICATE blocks into raw DER byte strings."""
    if isinstance(pem_bytes, str):
        try:
            raw = pem_bytes.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise Asn1Error(f"Invalid PEM text encoding: {exc}") from exc
    elif isinstance(pem_bytes, (bytes, bytearray)):
        raw = bytes(pem_bytes)
    else:
        raise Asn1Error("PEM input must be bytes or str")

    matches = _PEM_CERT_RE.findall(raw)
    if not matches:
        raise Asn1Error("No PEM CERTIFICATE block found")

    ders: list[bytes] = []
    for b64_block in matches:
        compact = b"".join(b64_block.split())
        if not compact:
            raise Asn1Error("Empty PEM CERTIFICATE block")
        try:
            der = base64.b64decode(compact, validate=True)
        except Exception as exc:
            raise Asn1Error(f"Invalid base64 in PEM CERTIFICATE block: {exc}") from exc
        if not der:
            raise Asn1Error("Decoded PEM CERTIFICATE block is empty")
        ders.append(der)
    return ders


def der_to_pem(der_bytes: bytes) -> str:
    """Encode a DER certificate into PEM format."""
    b64 = base64.encodebytes(der_bytes).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n"


def load_cert_ders(raw_bytes: bytes) -> list[bytes]:
    """Load certificate DER bytes from either PEM or raw DER content."""
    if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
        return pem_to_ders(raw_bytes)
    if not raw_bytes:
        raise Asn1Error("Certificate data is empty")
    return [raw_bytes]


def _read_tlv(data: bytes, offset: int, end: int) -> tuple[DerNode, int]:
    if offset >= end:
        raise Asn1Error("Unexpected end of DER data")

    start = offset
    b0 = data[offset]
    offset += 1
    tag_class = (b0 >> 6) & 0x03
    constructed = bool(b0 & 0x20)
    tag_num = b0 & 0x1F

    if tag_num == 0x1F:
        tag_num = 0
        first_sub = True
        while True:
            if offset >= end:
                raise Asn1Error("Truncated high-tag-number in DER")
            b = data[offset]
            offset += 1
            if first_sub and (b & 0x7F) == 0:
                raise Asn1Error("Non-canonical high-tag-number in DER")
            first_sub = False
            tag_num = (tag_num << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break

    if offset >= end:
        raise Asn1Error("Truncated length in DER")

    l0 = data[offset]
    offset += 1
    if l0 == 0x80:
        raise Asn1Error("Indefinite length encoding is invalid in DER")
    if l0 < 0x80:
        length = l0
    else:
        num_octets = l0 & 0x7F
        if offset + num_octets > end:
            raise Asn1Error("Truncated multi-byte length in DER")
        len_bytes = data[offset : offset + num_octets]
        offset += num_octets
        if len_bytes[0] == 0:
            raise Asn1Error("Non-canonical leading zero in DER length")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise Asn1Error("Non-canonical long-form DER length for short value")

    value_end = offset + length
    if value_end > end:
        raise Asn1Error("DER value exceeds container bounds")

    node = DerNode(
        tag_class=tag_class,
        constructed=constructed,
        tag_num=tag_num,
        value=data[offset:value_end],
        raw=data[start:value_end],
    )
    return node, value_end


def _parse_single(data: bytes) -> DerNode:
    node, next_off = _read_tlv(data, 0, len(data))
    if next_off != len(data):
        raise Asn1Error("Trailing bytes after DER element")
    return node


def _parse_children(node: DerNode) -> list[DerNode]:
    if not node.constructed:
        raise Asn1Error("Expected constructed ASN.1 node")
    children: list[DerNode] = []
    pos = 0
    end = len(node.value)
    while pos < end:
        child, pos = _read_tlv(node.value, pos, end)
        children.append(child)
    return children


def _expect_universal(node: DerNode, tag_num: int, *, constructed: bool | None = None) -> None:
    if node.tag_class != 0 or node.tag_num != tag_num:
        raise Asn1Error(
            f"Unexpected ASN.1 tag: class={node.tag_class} num={node.tag_num} (expected universal {tag_num})"
        )
    if constructed is not None and node.constructed != constructed:
        raise Asn1Error(
            f"Unexpected ASN.1 constructed flag for tag {tag_num}: {node.constructed}"
        )


def _decode_boolean(node: DerNode) -> bool:
    _expect_universal(node, _TAG_BOOLEAN, constructed=False)
    if len(node.value) != 1:
        raise Asn1Error("Invalid BOOLEAN length in DER")
    return node.value[0] != 0


def _decode_integer(node: DerNode) -> int:
    _expect_universal(node, _TAG_INTEGER, constructed=False)
    val = node.value
    if not val:
        raise Asn1Error("Empty INTEGER in DER")
    if len(val) > 1:
        if val[0] == 0x00 and (val[1] & 0x80) == 0:
            raise Asn1Error("Non-canonical positive INTEGER in DER")
        if val[0] == 0xFF and (val[1] & 0x80) != 0:
            raise Asn1Error("Non-canonical negative INTEGER in DER")
    return int.from_bytes(val, "big", signed=True)


def _decode_oid(node: DerNode) -> str:
    _expect_universal(node, _TAG_OID, constructed=False)
    val = node.value
    if not val:
        raise Asn1Error("Empty OBJECT IDENTIFIER in DER")

    subids: list[int] = []
    pos = 0
    while pos < len(val):
        if val[pos] == 0x80:
            raise Asn1Error("Non-canonical OID subidentifier in DER")
        sub = 0
        sub_octets = 0
        while True:
            if pos >= len(val):
                raise Asn1Error("Truncated OID subidentifier in DER")
            sub_octets += 1
            if sub_octets > 20:
                raise Asn1Error("OID subidentifier exceeds maximum supported length")
            b = val[pos]
            pos += 1
            sub = (sub << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        subids.append(sub)

    first_subid = subids[0]
    first_arc = min(first_subid // 40, 2)
    second_arc = first_subid - first_arc * 40
    arcs = [first_arc, second_arc, *subids[1:]]
    return ".".join(str(a) for a in arcs)


def _decode_bit_string(node: DerNode) -> tuple[int, bytes]:
    _expect_universal(node, _TAG_BIT_STRING, constructed=False)
    if not node.value:
        raise Asn1Error("Empty BIT STRING in DER")
    unused_bits = node.value[0]
    if unused_bits > 7:
        raise Asn1Error(f"Invalid unused bits in BIT STRING: {unused_bits}")
    if len(node.value) == 1 and unused_bits != 0:
        raise Asn1Error("Non-zero unused bits in empty BIT STRING")
    return unused_bits, node.value[1:]


def _decode_octet_string(node: DerNode) -> bytes:
    _expect_universal(node, _TAG_OCTET_STRING, constructed=False)
    return node.value


def _decode_time(node: DerNode) -> datetime:
    if node.tag_class != 0 or node.constructed:
        raise Asn1Error("Invalid Time ASN.1 encoding")
    try:
        text = node.value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Asn1Error(f"Non-ASCII certificate timestamp: {exc}") from exc

    if node.tag_num == _TAG_UTC_TIME:
        if len(text) != 13 or not text.endswith("Z") or not text[:-1].isdigit():
            raise Asn1Error(f"Invalid UTCTime value: {text!r}")
        yy = int(text[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        rest = text[2:12]
    elif node.tag_num == _TAG_GENERALIZED_TIME:
        if len(text) != 15 or not text.endswith("Z") or not text[:-1].isdigit():
            raise Asn1Error(f"Invalid GeneralizedTime value: {text!r}")
        year = int(text[0:4])
        rest = text[4:14]
    else:
        raise Asn1Error(f"Unexpected Time tag: {node.tag_num}")

    try:
        return datetime(
            year,
            int(rest[0:2]),
            int(rest[2:4]),
            int(rest[4:6]),
            int(rest[6:8]),
            int(rest[8:10]),
            tzinfo=timezone.utc,
        )
    except ValueError as exc:
        raise Asn1Error(f"Invalid calendar timestamp {text!r}: {exc}") from exc


def _decode_algorithm_identifier(node: DerNode) -> tuple[str, bool]:
    _expect_universal(node, _TAG_SEQUENCE, constructed=True)
    children = _parse_children(node)
    if not children or len(children) > 2:
        raise Asn1Error(f"Invalid AlgorithmIdentifier child count: {len(children)}")
    oid = _decode_oid(children[0])
    params_present = len(children) == 2
    return oid, params_present


def _decode_dir_string(node: DerNode) -> str:
    if node.tag_class != 0 or node.constructed:
        return node.value.hex()
    tag = node.tag_num
    try:
        if tag == _TAG_UTF8_STRING:
            return node.value.decode("utf-8")
        if tag in (_TAG_PRINTABLE_STRING, _TAG_IA5_STRING, _TAG_NUMERIC_STRING, _TAG_VISIBLE_STRING):
            return node.value.decode("ascii")
        if tag == _TAG_T61_STRING:
            return node.value.decode("latin-1")
        if tag == _TAG_BMP_STRING:
            return node.value.decode("utf-16-be")
        if tag == _TAG_UNIVERSAL_STRING:
            return node.value.decode("utf-32-be")
    except UnicodeDecodeError as exc:
        raise Asn1Error(f"Invalid directory string encoding: {exc}") from exc
    return node.value.hex()


def _decode_name(node: DerNode) -> tuple[bytes, str]:
    _expect_universal(node, _TAG_SEQUENCE, constructed=True)
    rdn_nodes = _parse_children(node)
    parts: list[str] = []
    for rdn in rdn_nodes:
        _expect_universal(rdn, _TAG_SET, constructed=True)
        atvs = _parse_children(rdn)
        if not atvs:
            raise Asn1Error("Empty RelativeDistinguishedName SET in Name")
        atv_strs: list[str] = []
        for atv in atvs:
            _expect_universal(atv, _TAG_SEQUENCE, constructed=True)
            items = _parse_children(atv)
            if len(items) != 2:
                raise Asn1Error("AttributeTypeAndValue must have 2 elements")
            oid = _decode_oid(items[0])
            label = _OID_NAMES.get(oid, oid)
            val = _decode_dir_string(items[1])
            atv_strs.append(f"{label}={val}")
        parts.append("+".join(atv_strs))
    return node.raw, ", ".join(parts)


def _decode_basic_constraints(ext: ParsedExtension) -> BasicConstraints:
    seq = _parse_single(ext.value_bytes)
    _expect_universal(seq, _TAG_SEQUENCE, constructed=True)
    children = _parse_children(seq)
    is_ca = False
    pathlen: int | None = None
    if len(children) == 1:
        if children[0].tag_class == 0 and children[0].tag_num == _TAG_BOOLEAN:
            is_ca = _decode_boolean(children[0])
        elif children[0].tag_class == 0 and children[0].tag_num == _TAG_INTEGER:
            pathlen = _decode_integer(children[0])
        else:
            raise Asn1Error("Invalid element in BasicConstraints")
    elif len(children) == 2:
        is_ca = _decode_boolean(children[0])
        pathlen = _decode_integer(children[1])
    elif len(children) > 2:
        raise Asn1Error("Too many elements in BasicConstraints")

    if pathlen is not None and pathlen < 0:
        raise Asn1Error("Negative pathLenConstraint in BasicConstraints")
    return BasicConstraints(is_ca=is_ca, pathlen=pathlen, critical=ext.critical)


def _decode_key_usage(ext: ParsedExtension) -> KeyUsage:
    node = _parse_single(ext.value_bytes)
    unused_bits, raw = _decode_bit_string(node)
    total_bits = len(raw) * 8 - unused_bits
    bits: set[str] = set()
    for idx in range(min(len(_KEY_USAGE_BITS), total_bits)):
        if (raw[idx // 8] >> (7 - (idx % 8))) & 1:
            bits.add(_KEY_USAGE_BITS[idx])
    return KeyUsage(critical=ext.critical, bits=bits)


def _decode_eku(ext: ParsedExtension) -> list[str]:
    seq = _parse_single(ext.value_bytes)
    _expect_universal(seq, _TAG_SEQUENCE, constructed=True)
    children = _parse_children(seq)
    return [_decode_oid(child) for child in children]


def _decode_san(ext: ParsedExtension) -> list[str]:
    seq = _parse_single(ext.value_bytes)
    _expect_universal(seq, _TAG_SEQUENCE, constructed=True)
    children = _parse_children(seq)
    entries: list[str] = []
    for gn in children:
        if gn.tag_class != 2:
            raise Asn1Error("GeneralName in SubjectAltName must be context-specific")
        if gn.tag_num == 1:
            try:
                entries.append(f"email:{gn.value.decode('ascii')}")
            except UnicodeDecodeError as exc:
                raise Asn1Error(f"Invalid rfc822Name in SAN: {exc}") from exc
        elif gn.tag_num == 2:
            try:
                entries.append(f"dns:{gn.value.decode('ascii')}")
            except UnicodeDecodeError as exc:
                raise Asn1Error(f"Invalid dNSName in SAN: {exc}") from exc
        elif gn.tag_num == 6:
            try:
                entries.append(f"uri:{gn.value.decode('ascii')}")
            except UnicodeDecodeError as exc:
                raise Asn1Error(f"Invalid URI in SAN: {exc}") from exc
        elif gn.tag_num == 7:
            try:
                ip_obj = ipaddress.ip_address(gn.value)
            except ValueError as exc:
                raise Asn1Error(f"Invalid iPAddress in SAN: {exc}") from exc
            entries.append(f"ip:{ip_obj}")
        # Other GeneralName choices (otherName, directoryName, etc.) are valid in X.509; skip safely.
    return entries


def _decode_ski(ext: ParsedExtension) -> bytes:
    node = _parse_single(ext.value_bytes)
    return _decode_octet_string(node)


def _decode_aki(ext: ParsedExtension) -> bytes | None:
    seq = _parse_single(ext.value_bytes)
    _expect_universal(seq, _TAG_SEQUENCE, constructed=True)
    for child in _parse_children(seq):
        if child.tag_class == 2 and not child.constructed and child.tag_num == 0:
            return child.value
    return None


def parse_certificate(der_bytes: bytes) -> ParsedCertificate:
    """Parse an X.509 v3 DER certificate into a structured ParsedCertificate."""
    if not isinstance(der_bytes, (bytes, bytearray)) or not der_bytes:
        raise Asn1Error("Certificate DER input must be non-empty bytes")

    root = _parse_single(bytes(der_bytes))
    _expect_universal(root, _TAG_SEQUENCE, constructed=True)
    top_children = _parse_children(root)
    if len(top_children) != 3:
        raise Asn1Error(f"X.509 Certificate SEQUENCE must have 3 fields, got {len(top_children)}")

    tbs_node, sig_alg_node, sig_val_node = top_children
    _expect_universal(tbs_node, _TAG_SEQUENCE, constructed=True)
    cert_sig_oid, cert_sig_params_present = _decode_algorithm_identifier(sig_alg_node)
    _decode_bit_string(sig_val_node)

    tbs_children = _parse_children(tbs_node)
    idx = 0
    if idx < len(tbs_children) and tbs_children[idx].tag_class == 2 and tbs_children[idx].tag_num == 0:
        ver_wrapper = tbs_children[idx]
        if not ver_wrapper.constructed:
            raise Asn1Error("TBSCertificate [0] version tag must be constructed")
        ver_inner = _parse_children(ver_wrapper)
        if len(ver_inner) != 1:
            raise Asn1Error("TBSCertificate [0] version must contain exactly 1 INTEGER")
        version = _decode_integer(ver_inner[0])
        idx += 1
    else:
        version = 0

    if version != 2:
        raise Asn1Error(f"Unsupported X.509 certificate version {version + 1}; only v3 is supported")

    if len(tbs_children) - idx < 6:
        raise Asn1Error("TBSCertificate missing required fields")

    serial_number = _decode_integer(tbs_children[idx])
    serial_hex = f"{serial_number:x}"
    tbs_sig_oid, tbs_sig_params_present = _decode_algorithm_identifier(tbs_children[idx + 1])
    issuer_der, issuer_str = _decode_name(tbs_children[idx + 2])

    validity_node = tbs_children[idx + 3]
    _expect_universal(validity_node, _TAG_SEQUENCE, constructed=True)
    val_children = _parse_children(validity_node)
    if len(val_children) != 2:
        raise Asn1Error("Validity SEQUENCE must contain notBefore and notAfter")
    not_before = _decode_time(val_children[0])
    not_after = _decode_time(val_children[1])

    subject_der, subject_str = _decode_name(tbs_children[idx + 4])

    spki_node = tbs_children[idx + 5]
    _expect_universal(spki_node, _TAG_SEQUENCE, constructed=True)
    spki_children = _parse_children(spki_node)
    if len(spki_children) != 2:
        raise Asn1Error("SubjectPublicKeyInfo SEQUENCE must contain 2 fields")
    spki_oid, spki_params_present = _decode_algorithm_identifier(spki_children[0])
    _decode_bit_string(spki_children[1])

    idx += 6
    extensions: dict[str, ParsedExtension] = {}
    seen_opt_tags: set[int] = set()
    while idx < len(tbs_children):
        opt = tbs_children[idx]
        if opt.tag_class != 2 or opt.tag_num not in (1, 2, 3):
            raise Asn1Error(f"Unexpected trailing field in TBSCertificate: class={opt.tag_class} tag={opt.tag_num}")
        if opt.tag_num in seen_opt_tags:
            raise Asn1Error(f"Duplicate optional tag [{opt.tag_num}] in TBSCertificate")
        seen_opt_tags.add(opt.tag_num)
        if opt.tag_num == 3:
            if not opt.constructed:
                raise Asn1Error("TBSCertificate [3] extensions wrapper must be constructed")
            ext_seq_nodes = _parse_children(opt)
            if len(ext_seq_nodes) != 1:
                raise Asn1Error("TBSCertificate [3] must contain exactly 1 Extensions SEQUENCE")
            _expect_universal(ext_seq_nodes[0], _TAG_SEQUENCE, constructed=True)
            for ext_node in _parse_children(ext_seq_nodes[0]):
                _expect_universal(ext_node, _TAG_SEQUENCE, constructed=True)
                ext_fields = _parse_children(ext_node)
                if len(ext_fields) == 2:
                    ext_oid = _decode_oid(ext_fields[0])
                    critical = False
                    ext_val = _decode_octet_string(ext_fields[1])
                elif len(ext_fields) == 3:
                    ext_oid = _decode_oid(ext_fields[0])
                    critical = _decode_boolean(ext_fields[1])
                    ext_val = _decode_octet_string(ext_fields[2])
                else:
                    raise Asn1Error(f"Invalid Extension field count: {len(ext_fields)}")
                if ext_oid in extensions:
                    raise Asn1Error(f"Duplicate X.509 extension OID: {ext_oid}")
                extensions[ext_oid] = ParsedExtension(oid=ext_oid, critical=critical, value_bytes=ext_val)
        idx += 1

    bc = _decode_basic_constraints(extensions[OID_BASIC_CONSTRAINTS]) if OID_BASIC_CONSTRAINTS in extensions else None
    ku = _decode_key_usage(extensions[OID_KEY_USAGE]) if OID_KEY_USAGE in extensions else None
    eku = _decode_eku(extensions[OID_EXT_KEY_USAGE]) if OID_EXT_KEY_USAGE in extensions else []
    san = _decode_san(extensions[OID_SAN]) if OID_SAN in extensions else []
    ski = _decode_ski(extensions[OID_SKI]) if OID_SKI in extensions else None
    aki_keyid = _decode_aki(extensions[OID_AKI]) if OID_AKI in extensions else None

    return ParsedCertificate(
        version=version,
        serial_number=serial_number,
        serial_hex=serial_hex,
        tbs_signature_oid=tbs_sig_oid,
        cert_signature_oid=cert_sig_oid,
        tbs_signature_params_present=tbs_sig_params_present,
        cert_signature_params_present=cert_sig_params_present,
        issuer_der=issuer_der,
        issuer_str=issuer_str,
        subject_der=subject_der,
        subject_str=subject_str,
        not_before=not_before,
        not_after=not_after,
        spki_oid=spki_oid,
        spki_params_present=spki_params_present,
        extensions=extensions,
        basic_constraints=bc,
        key_usage=ku,
        ext_key_usage=eku,
        san=san,
        ski=ski,
        aki_keyid=aki_keyid,
    )
