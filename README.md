# certwatch

Check a site's TLS certificate chain and get warned **before** it expires. It also catches
weak keys, SHA-1 signatures, the wrong hostname, chains out of order, servers that still
accept TLS 1.0, and certificates a normal client won't trust.

**Live page:** https://zetatg.github.io/certwatch/ (paste certificates; parsed in your browser)

![certwatch flagging a 1024-bit SHA-1 certificate, with the chain shown below](docs/screenshot.png)

## CLI

```
$ certwatch 127.0.0.1:8443 --cafile tests/fixtures/root.pem     # the test server from tests/
OK  127.0.0.1:8443  396 days left
  TLSv1.3, TLS_AES_256_GCM_SHA384 (256-bit), trusted
  [0] leaf         test.local  ← certwatch Test Intermediate
      2026-12-03 → 2028-01-04   RSA 2048   sha256WithRSA
      names: test.local, *.test.local, 127.0.0.1
  [1] intermediate certwatch Test Intermediate  ← certwatch Test Root
      2026-12-03 → 2031-12-02   RSA 2048   sha256WithRSA
```

```
pip install .                                     # or: python -m certwatch ...
certwatch yoursite.com api.yoursite.com:8443      # several at once
certwatch --list domains.txt --warn-days 21       # one host per line, # comments ok
certwatch --pem chain.pem --host yoursite.com     # inspect saved certificates offline
certwatch yoursite.com --json
```

**Exit codes:** `0` all fine, `1` a warning (e.g. expiring within `--warn-days`), `2` a failure
(expired, wrong host, untrusted, unreachable). That makes it easy to use in cron or CI.

Use Python 3.13+ to read the full chain the server sends. Older versions still work but can
only read the server's own certificate.

## Daily expiry alerts with GitHub Actions

Copy [`examples/certwatch.yml`](examples/certwatch.yml) into `.github/workflows/` of any repo
and list your domains in `domains.txt`. It runs every morning, and the run fails (GitHub
emails you) when a certificate expires within 21 days or breaks. No server needed.

## What it checks

| Check | Level |
|---|---|
| Expired / not yet valid | fail |
| Expires within `--warn-days` (default 30) | warn |
| RSA key < 2048 bits, EC key < 256 bits | fail |
| SHA-1 / MD5 signature (except on self-signed roots) | fail |
| Hostname not covered by the subjectAltNames (wildcards cover one label only) | fail |
| No subjectAltName | warn |
| Server certificate valid longer than 398 days | warn |
| Self-signed server certificate | fail |
| Only the server certificate sent (missing intermediate) | warn |
| Chain out of order / an intermediate missing in the middle | warn |
| Root certificate sent (harmless, just extra bytes) | info |
| *Live only:* not trusted by a normal client, TLS < 1.2 negotiated, still accepts TLS 1.0/1.1, weak cipher | fail / warn |

## How it works

`certwatch/x509.py` is a small, dependency-free DER parser that reads just what's needed:
names, validity, key type and size, signature algorithm, subjectAltNames and basicConstraints.
`docs/certwatch.js` is a line-for-line JavaScript port, so the web page parses certificates
in your browser.

The live check connects twice:

1. With a normal verifying client, to see whether the certificate is **trusted**.
2. Without verifying, so broken certificates can still be inspected.

It then tries a TLS 1.0 and a TLS 1.1 handshake to see whether the server still accepts them.

## Code

```
certwatch/x509.py       DER/PEM certificate parser
certwatch/core.py       the rules: expiry, keys, signatures, hostname, chain
certwatch/live.py       TLS connection: chain, version, cipher, trust, legacy protocols
certwatch/__main__.py   the CLI
docs/                   the web page; certwatch.js mirrors x509.py + core.py
examples/               a ready-to-copy GitHub Actions workflow
tests/                  Python + Node tests, incl. Python↔JS parity on 225 cases and a local TLS server
tests/fixtures/         TEST-ONLY certificates (make_fixtures.sh regenerates them)
```

```
python -m unittest discover -s tests -v
node --test "tests/*.test.mjs"
```

## License

MIT
