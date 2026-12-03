"""Check a certificate chain: expiry, key strength, signature, hostname, chain order.

Pure functions over parsed certs, so the same rules run on a live connection (CLI) or on
PEM text pasted into the web page. docs/certwatch.js mirrors this file.
"""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field

DAY = 86400
MAX_LEAF_DAYS = 398          # browsers reject longer-lived leaf certs issued since Sept 2020
WEAK_SIGS = {"md5WithRSA", "sha1WithRSA", "ecdsa-with-SHA1"}
LEVELS = {"ok": 0, "info": 1, "warn": 2, "fail": 3}


@dataclass
class Finding:
    level: str      # info | warn | fail
    code: str
    cert: int       # index in the chain, -1 for the chain as a whole
    message: str


@dataclass
class Result:
    status: str                 # ok | warn | fail (worst finding)
    days_left: int | None       # for the leaf
    findings: list = field(default_factory=list)


def days_left(cert, now):
    return (cert.not_after - now) // DAY


def host_matches(cert, host):
    """RFC 6125 matching on subjectAltName (CN is ignored by browsers when SANs exist)."""
    host = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return any(ipaddress.ip_address(x) == ip for x in cert.san_ip)
    except ValueError:
        pass
    names = cert.san_dns or ([cert.subject["CN"]] if "CN" in cert.subject else [])
    for n in names:
        n = n.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and "." in host:
            label, rest = host.split(".", 1)
            if rest == n[2:] and label and rest.count(".") >= 1:
                return True
    return False


def role(chain, i):
    if i == 0:
        return "leaf"
    return "root" if chain[i].self_signed else "intermediate"


def analyze(chain, host=None, now=None, warn_days=30):
    now = int(time.time()) if now is None else now
    out = []
    if not chain:
        return Result("fail", None, [Finding("fail", "empty", -1, "No certificates found.")])

    for i, c in enumerate(chain):
        who = f"{role(chain, i)} ({c.label()})"
        left = days_left(c, now)
        if now < c.not_before:
            out.append(Finding("fail", "not-yet-valid", i, f"The {who} isn't valid until {_d(c.not_before)}."))
        elif now >= c.not_after:
            out.append(Finding("fail", "expired", i, f"The {who} expired on {_d(c.not_after)} ({-left} days ago)."))
        elif left < warn_days:
            out.append(Finding("warn", "expiring", i, f"The {who} expires in {left} day(s), on {_d(c.not_after)}."))
        if c.key_type == "RSA" and c.key_bits < 2048:
            out.append(Finding("fail", "weak-key", i, f"The {who} uses a {c.key_bits}-bit RSA key; 2048 is the minimum."))
        elif c.key_type == "EC" and 0 < c.key_bits < 256:
            out.append(Finding("fail", "weak-key", i, f"The {who} uses a {c.key_bits}-bit EC key; 256 is the minimum."))
        if c.sig_alg in WEAK_SIGS and not c.self_signed:
            out.append(Finding("fail", "weak-signature", i,
                               f"The {who} is signed with {c.sig_alg}; SHA-1/MD5 signatures can be forged and browsers reject them."))

    leaf = chain[0]
    if host and not host_matches(leaf, host):
        names = ", ".join(leaf.san_dns + leaf.san_ip) or leaf.subject.get("CN", "nothing")
        out.append(Finding("fail", "hostname", 0, f"The certificate is for {names}, not {host}."))
    if not leaf.san_dns and not leaf.san_ip:
        out.append(Finding("warn", "no-san", 0, "The certificate has no subjectAltName; modern browsers require one."))
    life = (leaf.not_after - leaf.not_before) // DAY
    if life > MAX_LEAF_DAYS and not leaf.is_ca:
        out.append(Finding("warn", "long-validity", 0,
                           f"Valid for {life} days; browsers reject server certificates valid for more than {MAX_LEAF_DAYS}."))
    if leaf.is_ca and len(chain) > 1:
        out.append(Finding("warn", "leaf-is-ca", 0, "The first certificate is a CA certificate, not a server certificate."))
    if len(chain) == 1 and leaf.self_signed:
        out.append(Finding("fail", "self-signed", 0,
                           "Self-signed: browsers won't trust it. Fine for a home lab; use Let's Encrypt for anything public."))
    elif len(chain) == 1:
        out.append(Finding("warn", "incomplete", -1,
                           "Only the server certificate was sent. Send the intermediate too, or some clients (Android, curl) will fail."))

    for i in range(len(chain) - 1):
        if chain[i].issuer_raw != chain[i + 1].subject_raw:
            out.append(Finding("warn", "order", i,
                               f"Certificate {i + 1} ({chain[i].label()}) isn't issued by the next one ({chain[i + 1].label()}); "
                               "the chain is out of order or missing an intermediate."))
    if len(chain) > 1 and chain[-1].self_signed:
        out.append(Finding("info", "root-sent", len(chain) - 1,
                           "The root certificate is included; clients already have it, so it's just extra bytes."))

    status = max((f.level for f in out), key=lambda l: LEVELS[l], default="ok")
    if status == "info":
        status = "ok"
    return Result(status, days_left(leaf, now), out)


def _d(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))
