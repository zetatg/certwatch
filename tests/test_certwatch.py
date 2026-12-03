import io
import json
import socket
import ssl
import sys
import threading
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from certwatch import core, live, x509  # noqa: E402
from certwatch.__main__ import main  # noqa: E402

FX = ROOT / "tests" / "fixtures"
DAY = core.DAY


def load(*names):
    return x509.parse_pem("".join((FX / n).read_text() for n in names))


def codes(res):
    return {f.code for f in res.findings}


class Parse(unittest.TestCase):
    def test_chain(self):
        leaf, inter = load("chain.pem")
        self.assertEqual(leaf.subject["CN"], "test.local")
        self.assertEqual(leaf.issuer["CN"], "certwatch Test Intermediate")
        self.assertEqual((leaf.key_type, leaf.key_bits, leaf.sig_alg), ("RSA", 2048, "sha256WithRSA"))
        self.assertEqual(leaf.san_dns, ["test.local", "*.test.local"])
        self.assertEqual(leaf.san_ip, ["127.0.0.1"])
        self.assertFalse(leaf.is_ca)
        self.assertTrue(inter.is_ca)
        self.assertEqual(leaf.issuer_raw, inter.subject_raw)
        self.assertEqual(inter.subject["C"], "KZ")

    def test_matches_openssl(self):
        import subprocess, shutil
        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        out = subprocess.run(["openssl", "x509", "-in", str(FX / "leaf.pem"), "-noout", "-serial", "-enddate",
                              "-fingerprint", "-sha256"], capture_output=True, text=True).stdout
        leaf = load("leaf.pem")[0]
        self.assertIn("serial=" + leaf.serial.upper(), out.replace("serial=00", "serial="))
        self.assertIn(leaf.sha256.upper(), out.replace(":", ""))

    def test_key_types(self):
        self.assertEqual((lambda c: (c.key_type, c.key_bits, c.curve, c.sig_alg))(load("selfsigned-ec.pem")[0]),
                         ("EC", 256, "P-256", "ecdsa-with-SHA256"))
        self.assertEqual(load("ed25519.pem")[0].key_type, "Ed25519")
        self.assertEqual(load("weak.pem")[0].key_bits, 1024)

    def test_junk(self):
        with self.assertRaises(x509.DERError):
            x509.parse_pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
        self.assertEqual(x509.parse_pem("no certs here"), [])


class Rules(unittest.TestCase):
    def setUp(self):
        self.chain = load("chain.pem")
        self.leaf = self.chain[0]
        self.fresh = self.leaf.not_before + 10 * DAY

    def test_good_chain_is_ok(self):
        r = core.analyze(self.chain, host="www.test.local", now=self.fresh)
        self.assertEqual(r.status, "ok")
        self.assertEqual(r.findings, [])
        self.assertEqual(r.days_left, (self.leaf.not_after - self.fresh) // DAY)

    def test_expiry_timeline(self):
        a = self.leaf.not_after
        self.assertIn("expiring", codes(core.analyze(self.chain, now=a - 5 * DAY)))
        self.assertNotIn("expiring", codes(core.analyze(self.chain, now=a - 5 * DAY, warn_days=3)))
        r = core.analyze(self.chain, now=a + 3 * DAY)
        self.assertEqual(r.status, "fail")
        self.assertIn("expired", codes(r))
        self.assertEqual(r.days_left, -3)
        self.assertIn("not-yet-valid", codes(core.analyze(self.chain, now=self.leaf.not_before - DAY)))

    def test_hostnames(self):
        m = core.host_matches
        self.assertTrue(m(self.leaf, "test.local"))
        self.assertTrue(m(self.leaf, "WWW.Test.Local."))
        self.assertFalse(m(self.leaf, "a.b.test.local"))   # wildcard covers one label only
        self.assertFalse(m(self.leaf, "evil.com"))
        self.assertTrue(m(self.leaf, "127.0.0.1"))
        self.assertFalse(m(self.leaf, "127.0.0.2"))
        self.assertIn("hostname", codes(core.analyze(self.chain, host="evil.com", now=self.fresh)))

    def test_weak_cert(self):
        r = core.analyze(load("weak.pem"), now=self.fresh)
        self.assertTrue({"weak-key", "weak-signature", "incomplete"} <= codes(r))

    def test_self_signed_and_long(self):
        ss = load("selfsigned-ec.pem")
        self.assertIn("self-signed", codes(core.analyze(ss, now=ss[0].not_before + DAY)))
        ll = load("longleaf.pem", "intermediate.pem")
        self.assertIn("long-validity", codes(core.analyze(ll, now=self.fresh)))

    def test_order_and_root(self):
        r = core.analyze(load("intermediate.pem", "leaf.pem", "root.pem"), now=self.fresh)
        self.assertTrue({"order", "leaf-is-ca"} <= codes(r))
        r = core.analyze(load("chain.pem", "root.pem"), now=self.fresh)
        self.assertEqual(codes(r), {"root-sent"})
        self.assertEqual(r.status, "ok")  # info only

    def test_empty(self):
        self.assertEqual(core.analyze([]).status, "fail")


class Target(unittest.TestCase):
    def test_split(self):
        s = live.split_target
        self.assertEqual(s("example.com"), ("example.com", 443))
        self.assertEqual(s("https://example.com/path"), ("example.com", 443))
        self.assertEqual(s("example.com:8443"), ("example.com", 8443))
        self.assertEqual(s("[::1]:9443"), ("::1", 9443))


class LiveServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import time
        if time.time() > load("leaf.pem")[0].not_after - 31 * DAY:
            raise unittest.SkipTest("test certificates are about to expire: run tests/fixtures/make_fixtures.sh")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(FX / "chain.pem"), str(FX / "leaf.key"))
        cls.sock = socket.socket()
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen()
        cls.port = cls.sock.getsockname()[1]
        cls.stop = False

        def serve():
            while not cls.stop:
                try:
                    c, _ = cls.sock.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(c, server_side=True).close()
                except Exception:
                    c.close()
        threading.Thread(target=serve, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.stop = True
        cls.sock.close()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_probe_trusted_with_test_ca(self):
        p = live.probe("127.0.0.1", self.port, cafile=str(FX / "root.pem"), check_legacy=False)
        self.assertTrue(p.trusted, p.trust_error)
        self.assertEqual(len(p.chain), 1 if p.partial else 2)
        self.assertIn(p.tls_version, ("TLSv1.2", "TLSv1.3"))

    def test_cli_json_untrusted(self):
        code, out, _ = self.run_cli(f"127.0.0.1:{self.port}", "--json", "--no-legacy")
        d = json.loads(out)[0]
        self.assertEqual(code, 2)
        self.assertEqual(d["status"], "fail")
        self.assertIn("untrusted", [f["code"] for f in d["findings"]])
        self.assertEqual(d["chain"][0]["subject"]["CN"], "test.local")

    def test_cli_ok_with_cafile(self):
        code, out, _ = self.run_cli(f"127.0.0.1:{self.port}", "--cafile", str(FX / "root.pem"))
        self.assertEqual(code, 0, out)
        self.assertIn("OK", out)

    def test_warn_days_exit_code(self):
        leaf = load("leaf.pem")[0]
        far = (leaf.not_after - leaf.not_before) // DAY + 10
        code, *_ = self.run_cli(f"127.0.0.1:{self.port}", "--cafile", str(FX / "root.pem"), "--warn-days", str(far), "--no-legacy")
        self.assertEqual(code, 1)

    def test_unreachable_and_list(self):
        lst = FX.parent / "_hosts.txt"
        lst.write_text(f"# comment\n127.0.0.1:1\n\n127.0.0.1:{self.port}  # test server\n")
        try:
            code, out, _ = self.run_cli("--list", str(lst), "--cafile", str(FX / "root.pem"), "--timeout", "2", "--no-legacy")
        finally:
            lst.unlink()
        self.assertEqual(code, 2)
        self.assertIn("Couldn't connect", out)
        self.assertIn("2 checked: 1 ok", out)

    def test_pem_mode(self):
        code, out, _ = self.run_cli("--pem", str(FX / "weak.pem"))
        self.assertEqual(code, 2)
        self.assertIn("1024-bit RSA", out)


if __name__ == "__main__":
    unittest.main()
