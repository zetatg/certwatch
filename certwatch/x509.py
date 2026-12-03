"""A small, dependency-free X.509 certificate parser (DER / PEM).

Only reads what certwatch needs: names, validity, key type/size, signature algorithm,
subjectAltNames and basicConstraints. docs/certwatch.js mirrors it for the web page.
"""
from __future__ import annotations

import base64
import calendar
import hashlib
import re
from dataclasses import dataclass, field

OIDS = {
    "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L",
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}
CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521),
          "1.3.132.0.10": ("secp256k1", 256)}
NAME_ORDER = ["CN", "O", "OU", "L", "ST", "C"]


class DERError(ValueError):
    pass


def _tlv(b, i):
    """Read one TLV at i -> (tag, start_of_value, end_of_value)."""
    if i + 2 > len(b):
        raise DERError("truncated")
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or i + n > len(b):
            raise DERError("bad length")
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    if i + ln > len(b):
        raise DERError("truncated")
    return tag, i, i + ln


def _children(b, s, e):
    out = []
    while s < e:
        t, vs, ve = _tlv(b, s)
        out.append((t, vs, ve))
        s = ve
    return out


def _oid(v):
    first = v[0]
    parts = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    n = 0
    for x in v[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def _str(tag, v):
    if tag == 0x1E:  # BMPString
        return v.decode("utf-16-be", "replace")
    return v.decode("utf-8" if tag == 0x0C else "latin-1", "replace")


def _name(b, s, e):
    d = {}
    for _t, rs, re_ in _children(b, s, e):            # SET
        for _t2, as_, ae in _children(b, rs, re_):     # SEQUENCE {oid, value}
            (ot, os_, oe), (vt, vs, ve) = _children(b, as_, ae)[:2]
            key = OIDS.get(_oid(b[os_:oe]))
            if key and key not in d:
                d[key] = _str(vt, b[vs:ve])
    return d


def _time(tag, v):
    s = v.decode("ascii")
    if tag == 0x17:   # UTCTime YYMMDDHHMMSSZ
        yy = int(s[0:2])
        y, rest = (1900 + yy if yy >= 50 else 2000 + yy), s[2:]
    else:             # GeneralizedTime YYYYMMDDHHMMSSZ
        y, rest = int(s[0:4]), s[4:]
    mo, d, h, mi = int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8])
    sec = int(rest[8:10]) if len(rest) >= 11 and rest[8:10].isdigit() else 0
    return calendar.timegm((y, mo, d, h, mi, sec, 0, 0, 0))


def iso(ts):
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


@dataclass
class Cert:
    subject: dict
    issuer: dict
    serial: str
    not_before: int        # unix seconds, UTC
    not_after: int
    sig_alg: str
    key_type: str
    key_bits: int
    curve: str | None
    san_dns: list = field(default_factory=list)
    san_ip: list = field(default_factory=list)
    is_ca: bool = False
    subject_raw: str = ""  # hex of the encoded Name, for chain linking
    issuer_raw: str = ""
    sha256: str = ""

    @property
    def self_signed(self):
        return self.subject_raw == self.issuer_raw

    def label(self, which="subject"):
        n = getattr(self, which)
        return n.get("CN") or n.get("O") or n.get("OU") or "(no name)"


def _int_bits(v):
    v = v.lstrip(b"\x00")
    return (len(v) - 1) * 8 + v[0].bit_length() if v else 0


def parse_der(der: bytes) -> Cert:
    try:
        b = der
        _t, cs, ce = _tlv(b, 0)
        tbs_t, tbs_s, tbs_e = _children(b, cs, ce)[0]
        sigalg = _children(b, cs, ce)[1]
        f = _children(b, tbs_s, tbs_e)
        i = 1 if f[0][0] == 0xA0 else 0                 # optional [0] version
        serial = b[f[i][1]:f[i][2]].hex()
        issuer, validity, subject, spki = f[i + 2], f[i + 3], f[i + 4], f[i + 5]
        (t1, a1, b1), (t2, a2, b2) = _children(b, validity[1], validity[2])[:2]
        nb, na = _time(t1, b[a1:b1]), _time(t2, b[a2:b2])
        sa = _children(b, sigalg[1], sigalg[2])[0]
        sig = _oid(b[sa[1]:sa[2]])
        # public key
        alg, bits = _children(b, spki[1], spki[2])[:2]
        alg_kids = _children(b, alg[1], alg[2])
        kt = _oid(b[alg_kids[0][1]:alg_kids[0][2]])
        key_type, key_bits, curve = OIDS.get(kt, kt), 0, None
        if key_type == "RSA":
            inner = b[bits[1] + 1:bits[2]]               # skip unused-bits byte
            _t, ks, ke = _tlv(inner, 0)
            n = _children(inner, ks, ke)[0]
            key_bits = _int_bits(inner[n[1]:n[2]])
        elif key_type == "EC" and len(alg_kids) > 1 and alg_kids[1][0] == 0x06:
            cid = _oid(b[alg_kids[1][1]:alg_kids[1][2]])
            curve, key_bits = CURVES.get(cid, (cid, 0))
        elif key_type == "Ed25519":
            key_bits = 256
        elif key_type == "Ed448":
            key_bits = 456
        cert = Cert(_name(b, subject[1], subject[2]), _name(b, issuer[1], issuer[2]), serial, nb, na,
                    OIDS.get(sig, sig), key_type, key_bits, curve,
                    subject_raw=b[subject[1]:subject[2]].hex(), issuer_raw=b[issuer[1]:issuer[2]].hex(),
                    sha256=hashlib.sha256(der).hexdigest())
        # extensions: [3] { SEQUENCE OF Extension }
        for t, s, e in f[i + 6:]:
            if t != 0xA3:
                continue
            _st, ss, se = _children(b, s, e)[0]
            for _xt, xs, xe in _children(b, ss, se):
                parts = _children(b, xs, xe)
                xid = _oid(b[parts[0][1]:parts[0][2]])
                val = parts[-1]                              # OCTET STRING (after optional critical)
                if xid == "2.5.29.17":                        # subjectAltName
                    _q, qs, qe = _tlv(b, val[1])
                    for gt, gs, ge in _children(b, qs, qe):
                        if gt == 0x82:
                            cert.san_dns.append(b[gs:ge].decode("ascii", "replace"))
                        elif gt == 0x87:
                            raw = b[gs:ge]
                            cert.san_ip.append(".".join(map(str, raw)) if len(raw) == 4 else
                                               ":".join(raw[k:k + 2].hex() for k in range(0, len(raw), 2)))
                elif xid == "2.5.29.19":                      # basicConstraints
                    _q, qs, qe = _tlv(b, val[1])
                    kids = _children(b, qs, qe)
                    cert.is_ca = bool(kids and kids[0][0] == 0x01 and b[kids[0][1]] != 0)
        return cert
    except (IndexError, DERError, UnicodeDecodeError, ValueError) as e:
        raise DERError("Not a valid X.509 certificate (the PEM block is damaged or isn't a certificate).") from None


PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


def parse_pem(text: str):
    """Every certificate in the text (works on `openssl s_client -showcerts` output too)."""
    return [parse_der(base64.b64decode(re.sub(r"\s+", "", m))) for m in PEM_RE.findall(text)]
