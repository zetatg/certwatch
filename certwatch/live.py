"""Connect to a server and collect what it presents: chain, TLS version, cipher, trust."""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field

from . import x509


@dataclass
class Probe:
    host: str
    port: int
    chain: list = field(default_factory=list)
    tls_version: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    trusted: bool | None = None
    trust_error: str | None = None
    legacy: dict = field(default_factory=dict)   # {"TLSv1": True/False/None, "TLSv1.1": ...}
    partial: bool = False                        # True if only the leaf could be read (Python < 3.13)


def split_target(t, default_port=443):
    t = t.strip()
    for p in ("https://", "http://"):
        if t.lower().startswith(p):
            t = t[len(p):]
    t = t.split("/", 1)[0]
    if t.startswith("["):                       # [::1]:443
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def _connect(host, port, ctx, timeout, sni):
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        return ctx.wrap_socket(sock, server_hostname=sni)
    except Exception:
        sock.close()
        raise


def probe(host, port=443, timeout=10, cafile=None, check_legacy=True):
    p = Probe(host, port)
    sni = host  # Python skips SNI for IP addresses itself, but still checks the name/IP

    # 1) does a normal, verifying client trust it?
    ctx = ssl.create_default_context(cafile=cafile)
    try:
        with _connect(host, port, ctx, timeout, sni):
            p.trusted = True
    except ssl.SSLCertVerificationError as e:
        p.trusted, p.trust_error = False, e.verify_message or str(e)
    except ssl.SSLError as e:
        p.trusted, p.trust_error = False, e.reason or str(e)

    # 2) grab the chain as sent, without verifying, so broken certs can still be inspected
    raw = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    raw.check_hostname = False
    raw.verify_mode = ssl.CERT_NONE
    with _connect(host, port, raw, timeout, sni) as s:
        p.tls_version = s.version()
        name, _proto, bits = s.cipher()
        p.cipher, p.cipher_bits = name, bits
        ders = []
        if hasattr(s, "get_unverified_chain"):        # Python 3.13+
            ders = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in (s.get_unverified_chain() or [])]
        if not ders:
            ders = [s.getpeercert(binary_form=True)]
            p.partial = True
        p.chain = [x509.parse_der(d) for d in ders if d]

    # 3) does it still accept TLS 1.0 / 1.1?
    if check_legacy:
        for label, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            p.legacy[label] = _accepts(host, port, ver, timeout, sni)
    return p


def _accepts(host, port, ver, timeout, sni):
    """True/False if the server does/doesn't accept this version; None if this machine can't test it."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ver
        ctx.maximum_version = ver
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _connect(host, port, ctx, timeout, sni):
            return True
    except ssl.SSLError as e:
        msg = (e.reason or str(e)).upper()
        if "NO_PROTOCOLS_AVAILABLE" in msg or "UNSUPPORTED_PROTOCOL" in msg and "CLIENT" in msg:
            return None
        return False
    except OSError:
        return False
