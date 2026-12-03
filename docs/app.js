import { parsePem, analyze, role, label, daysLeft, iso, fingerprint } from "./certwatch.js";

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

async function render() {
  const text = $("pem").value;
  $("err").hidden = true;
  if (!text.trim()) { $("result").hidden = true; return; }
  let chain;
  try { chain = parsePem(text); }
  catch (e) { $("err").textContent = e.message; $("err").hidden = false; $("result").hidden = true; return; }
  if (!chain.length) { $("err").textContent = "No -----BEGIN CERTIFICATE----- blocks found."; $("err").hidden = false; $("result").hidden = true; return; }

  const now = Math.floor(Date.now() / 1000);
  const warnDays = Math.max(1, parseInt($("warn").value, 10) || 30);
  const res = analyze(chain, { host: $("host").value.trim() || null, now, warnDays });
  $("badge").className = "badge " + res.status;
  $("badge").textContent = { ok: "OK", warn: "WARN", fail: "FAIL" }[res.status];
  $("days").textContent = res.days_left >= 0 ? `${res.days_left} days left` : `Expired ${-res.days_left} days ago`;
  $("sum").textContent = `${chain.length} certificate(s) · ${res.findings.filter((f) => f.level === "fail").length} problems · ${res.findings.filter((f) => f.level === "warn").length} warnings`;

  const fb = $("findings");
  fb.innerHTML = "";
  if (!res.findings.length) fb.append(el("div", "f info", "No problems found."));
  for (const f of res.findings) {
    const d = el("div", "f " + f.level);
    d.append(el("b", null, f.level), document.createTextNode(f.message));
    fb.append(d);
  }

  const cb = $("chain");
  cb.innerHTML = "";
  for (let i = 0; i < chain.length; i++) {
    const c = chain[i], left = daysLeft(c, now);
    const total = c.not_after - c.not_before, used = Math.min(1, Math.max(0, (now - c.not_before) / total));
    const card = el("div", "cert");
    card.append(el("div", "r", role(chain, i)), el("div", "n", label(c)));
    const life = el("div", "life " + (left < 0 ? "fail" : left < warnDays ? "warn" : ""));
    const bar = el("i"); bar.style.width = (used * 100).toFixed(1) + "%";
    life.append(bar);
    life.title = `${Math.round(used * 100)}% of its lifetime used`;
    card.append(life);
    const dl = el("dl");
    const row = (k, v) => { dl.append(el("dt", null, k), el("dd", null, v)); };
    row("Issued by", label(c, "issuer"));
    row("Valid", `${iso(c.not_before).slice(0, 10)} → ${iso(c.not_after).slice(0, 10)}  (${left >= 0 ? left + " days left" : "expired"})`);
    row("Key", `${c.key_type} ${c.key_bits}${c.curve ? " " + c.curve : ""}`);
    row("Signature", c.sig_alg);
    if (c.san_dns.length || c.san_ip.length) row("Names", [...c.san_dns, ...c.san_ip].join(", "));
    const org = [c.subject.O, c.subject.OU, c.subject.C].filter(Boolean).join(" · ");
    if (org) row("Subject", org);
    row("Serial", c.serial);
    const fp = el("dd", null, "…");
    dl.append(el("dt", null, "SHA-256"), fp);
    fingerprint(c).then((h) => (fp.textContent = h.match(/../g).join(":").toUpperCase())).catch(() => (fp.textContent = "n/a"));
    card.append(dl);
    cb.append(card);
  }
  $("result").hidden = false;
}

$("pem").addEventListener("input", render);
$("host").addEventListener("input", render);
$("warn").addEventListener("input", render);
for (const b of document.querySelectorAll("[data-x]")) b.addEventListener("click", async () => {
  $("pem").value = await fetch("examples/" + b.dataset.x).then((r) => r.text());
  $("host").value = { "chain.pem": "www.test.local", "weak.pem": "test.local", "selfsigned-ec.pem": "nas.home", "out-of-order.pem": "test.local" }[b.dataset.x];
  render();
});
