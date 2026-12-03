"""Regenerate tests/parity.json from the Python implementation (run after changing logic).

Times are relative to the fixtures' own dates, so the tests don't break as real time passes."""
import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from certwatch import core, x509  # noqa: E402

FX = ROOT / "tests" / "fixtures"
FILES = ["chain.pem", "leaf.pem", "intermediate.pem", "root.pem", "weak.pem", "selfsigned-ec.pem", "ed25519.pem", "longleaf.pem"]
DAY = core.DAY
out = {"parse": {}, "analyze": []}
for f in FILES:
    chain = x509.parse_pem((FX / f).read_text())
    out["parse"][f] = [{k: v for k, v in asdict(c).items() if k != "sha256"} | {"sha256": c.sha256} for c in chain]
    leaf = chain[0]
    for label, now in (("before", leaf.not_before - DAY), ("fresh", leaf.not_before + 10 * DAY),
                       ("soon", leaf.not_after - 5 * DAY), ("expired", leaf.not_after + 3 * DAY)):
        for host in (None, "test.local", "www.test.local", "a.b.test.local", "127.0.0.1", "nas.home", "evil.com"):
            r = core.analyze(chain, host=host, now=now, warn_days=30)
            out["analyze"].append({"file": f, "now": now, "host": host, "label": label, "result": asdict(r)})
# out-of-order chain, and a leaf + root with no intermediate
mixed = x509.parse_pem((FX / "intermediate.pem").read_text() + (FX / "leaf.pem").read_text() + (FX / "root.pem").read_text())
out["analyze"].append({"file": "intermediate+leaf+root", "now": mixed[1].not_before + DAY, "host": "test.local", "label": "order",
                       "result": asdict(core.analyze(mixed, host="test.local", now=mixed[1].not_before + DAY))})
(ROOT / "tests" / "parity.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
print("wrote tests/parity.json:", len(out["analyze"]), "cases")
