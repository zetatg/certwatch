"""certwatch — check TLS certificates and warn before they expire.

  certwatch example.com                      check one site
  certwatch example.com api.example.com:8443 several at once
  certwatch --list domains.txt --warn-days 21    one host per line (# comments ok)
  certwatch --pem chain.pem --host example.com   inspect saved certificates offline
  certwatch example.com --json

Exit code: 0 all fine, 1 a warning (e.g. expiring within --warn-days), 2 a failure
(expired, wrong host, untrusted, unreachable). Handy for cron jobs and GitHub Actions.
"""
import argparse
import json
import sys
import time
from dataclasses import asdict

from . import __version__, core, x509
from . import live as live_mod

COLOURS = {"ok": 32, "info": 36, "warn": 33, "fail": 31}
EXIT = {"ok": 0, "warn": 1, "fail": 2}


def c(text, code):
    return text if not sys.stdout.isatty() else f"\033[{code}m{text}\033[0m"


def _date(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def live_findings(p):
    out = []
    if p.trusted is False:
        out.append(core.Finding("fail", "untrusted", -1, f"Not trusted by a normal client: {p.trust_error}."))
    if p.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(core.Finding("fail", "old-tls", -1, f"The connection used {p.tls_version}; it should be TLS 1.2 or 1.3."))
    for ver, ok in p.legacy.items():
        if ok:
            out.append(core.Finding("warn", "legacy-tls", -1,
                                    f"Still accepts {ver}, which is deprecated. Disable it in the server's TLS settings."))
    if p.cipher_bits is not None and p.cipher_bits < 128:
        out.append(core.Finding("fail", "weak-cipher", -1, f"Negotiated a weak cipher ({p.cipher}, {p.cipher_bits}-bit)."))
    return out


def drop_partial(result, p):
    """With Python < 3.13 only the leaf is readable, so 'incomplete chain' would be a false alarm."""
    if p.partial:
        result.findings = [f for f in result.findings if f.code != "incomplete"]
        result.findings.append(core.Finding("info", "partial", -1,
                                            "Only the server certificate could be read (full chains need Python 3.13+)."))
        worst = max([f.level for f in result.findings], key=lambda l: core.LEVELS[l], default="ok")
        result.status = "ok" if worst == "info" else worst
    return result


def merge(result, extra):
    result.findings = extra + result.findings
    worst = max([result.status] + [f.level for f in extra], key=lambda l: core.LEVELS[l])
    result.status = "ok" if worst == "info" else worst
    return result


def print_one(title, chain, res, out, p=None):
    badge = {"ok": "OK", "warn": "WARN", "fail": "FAIL"}[res.status]
    days = f"{res.days_left} days left" if res.days_left is not None and res.days_left >= 0 else (
        f"expired {-res.days_left} days ago" if res.days_left is not None else "")
    out.write(f"\n{c(badge, '1;' + str(COLOURS[res.status]))}  {c(title, '1')}  {days}\n")
    if p:
        trust = "trusted" if p.trusted else "NOT trusted"
        out.write(f"  {p.tls_version}, {p.cipher} ({p.cipher_bits}-bit), {trust}\n")
    for i, cert in enumerate(chain):
        key = f"{cert.key_type} {cert.key_bits}" + (f" {cert.curve}" if cert.curve else "")
        out.write(f"  [{i}] {core.role(chain, i):12} {cert.label()}  ← {cert.label('issuer')}\n"
                  f"      {_date(cert.not_before)} → {_date(cert.not_after)}   {key}   {cert.sig_alg}\n")
        if i == 0 and (cert.san_dns or cert.san_ip):
            names = cert.san_dns + cert.san_ip
            out.write(f"      names: {', '.join(names[:8])}{' …' if len(names) > 8 else ''}\n")
    for f in res.findings:
        out.write(f"  {c(f.level.upper().ljust(4), COLOURS[f.level])}  {f.message}\n")


def read_list(path):
    hosts = []
    for line in open(path, encoding="utf-8"):
        line = line.split("#", 1)[0].strip()
        if line:
            hosts.append(line)
    return hosts


def main(argv=None):
    ap = argparse.ArgumentParser(prog="certwatch", description="Check TLS certificates and warn before they expire.")
    ap.add_argument("targets", nargs="*", help="host, host:port or https:// URL")
    ap.add_argument("--list", help="file with one host per line")
    ap.add_argument("--pem", help="inspect certificates from a PEM file instead of connecting")
    ap.add_argument("--host", help="with --pem: the hostname the certificate should cover")
    ap.add_argument("--warn-days", type=int, default=30, help="warn when a certificate expires within this many days (default 30)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--cafile", help="trust this CA bundle instead of the system store")
    ap.add_argument("--no-legacy", action="store_true", help="skip the TLS 1.0/1.1 probe")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    reports = []
    if a.pem:
        try:
            chain = x509.parse_pem(open(a.pem, encoding="utf-8", errors="replace").read())
        except (OSError, x509.DERError) as e:
            print(f"certwatch: {e}", file=sys.stderr)
            return 2
        res = core.analyze(chain, host=a.host, warn_days=a.warn_days)
        reports.append({"target": a.pem, "chain": chain, "result": res, "probe": None})
    else:
        targets = list(a.targets) + (read_list(a.list) if a.list else [])
        if not targets:
            ap.print_help()
            return 0
        for t in targets:
            host, port = live_mod.split_target(t)
            try:
                p = live_mod.probe(host, port, a.timeout, a.cafile, not a.no_legacy)
                res = merge(drop_partial(core.analyze(p.chain, host=host, warn_days=a.warn_days), p), live_findings(p))
                reports.append({"target": f"{host}:{port}", "chain": p.chain, "result": res, "probe": p})
            except Exception as e:
                res = core.Result("fail", None, [core.Finding("fail", "unreachable", -1, f"Couldn't connect: {e}")])
                reports.append({"target": f"{host}:{port}", "chain": [], "result": res, "probe": None})

    if a.json:
        print(json.dumps([{
            "target": r["target"], "status": r["result"].status, "days_left": r["result"].days_left,
            "findings": [asdict(f) for f in r["result"].findings],
            "chain": [{**asdict(cert), "not_before": x509.iso(cert.not_before), "not_after": x509.iso(cert.not_after)}
                      for cert in r["chain"]],
            "tls": None if not r["probe"] else {k: getattr(r["probe"], k) for k in
                                                 ("tls_version", "cipher", "cipher_bits", "trusted", "trust_error", "legacy", "partial")},
        } for r in reports], indent=2))
    else:
        for r in reports:
            print_one(r["target"], r["chain"], r["result"], sys.stdout, r["probe"])
        if len(reports) > 1:
            counts = {s: sum(r["result"].status == s for r in reports) for s in ("ok", "warn", "fail")}
            print(f"\n{len(reports)} checked: {counts['ok']} ok, {counts['warn']} warning, {counts['fail']} failing")
        print()
    worst = max((r["result"].status for r in reports), key=lambda s: core.LEVELS[s], default="ok")
    return EXIT[worst]


if __name__ == "__main__":
    sys.exit(main())
