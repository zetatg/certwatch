// Mirrors certwatch/x509.py + certwatch/core.py exactly (tests/ checks they agree).

const OIDS = {
  "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L",
  "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
  "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
  "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
  "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
};
const CURVES = { "1.2.840.10045.3.1.7": ["P-256", 256], "1.3.132.0.34": ["P-384", 384], "1.3.132.0.35": ["P-521", 521], "1.3.132.0.10": ["secp256k1", 256] };
export const DAY = 86400, MAX_LEAF_DAYS = 398;
const WEAK_SIGS = new Set(["md5WithRSA", "sha1WithRSA", "ecdsa-with-SHA1"]);
export const LEVELS = { ok: 0, info: 1, warn: 2, fail: 3 };

export class DERError extends Error {}

function tlv(b, i) {
  if (i + 2 > b.length) throw new DERError("truncated");
  const tag = b[i]; let ln = b[i + 1]; i += 2;
  if (ln & 0x80) {
    const n = ln & 0x7f;
    if (n === 0 || n > 4 || i + n > b.length) throw new DERError("bad length");
    ln = 0; for (let k = 0; k < n; k++) ln = ln * 256 + b[i + k];
    i += n;
  }
  if (i + ln > b.length) throw new DERError("truncated");
  return [tag, i, i + ln];
}
function children(b, s, e) { const out = []; while (s < e) { const t = tlv(b, s); out.push(t); s = t[2]; } return out; }
function oid(v) {
  const f = v[0], parts = f < 80 ? [Math.floor(f / 40), f % 40] : [2, f - 80];
  let n = 0;
  for (const x of v.subarray(1)) { n = n * 128 + (x & 0x7f); if (!(x & 0x80)) { parts.push(n); n = 0; } }
  return parts.join(".");
}
const hex = (v) => [...v].map((x) => x.toString(16).padStart(2, "0")).join("");
function str(tag, v) {
  if (tag === 0x1e) { let s = ""; for (let i = 0; i + 1 < v.length; i += 2) s += String.fromCharCode(v[i] * 256 + v[i + 1]); return s; }
  if (tag === 0x0c) return new TextDecoder("utf-8").decode(v);
  return String.fromCharCode(...v);
}
function name(b, s, e) {
  const d = {};
  for (const [, rs, re] of children(b, s, e))
    for (const [, as, ae] of children(b, rs, re)) {
      const [[, os, oe], [vt, vs, ve]] = children(b, as, ae);
      const key = OIDS[oid(b.subarray(os, oe))];
      if (key && !(key in d)) d[key] = str(vt, b.subarray(vs, ve));
    }
  return d;
}
function time(tag, v) {
  const s = String.fromCharCode(...v);
  let y, rest;
  if (tag === 0x17) { const yy = +s.slice(0, 2); y = yy >= 50 ? 1900 + yy : 2000 + yy; rest = s.slice(2); }
  else { y = +s.slice(0, 4); rest = s.slice(4); }
  const sec = rest.length >= 11 && /^\d\d$/.test(rest.slice(8, 10)) ? +rest.slice(8, 10) : 0;
  return Date.UTC(y, +rest.slice(0, 2) - 1, +rest.slice(2, 4), +rest.slice(4, 6), +rest.slice(6, 8), sec) / 1000;
}
export const iso = (ts) => new Date(ts * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const day = (ts) => iso(ts).slice(0, 10);
function intBits(v) { let i = 0; while (i < v.length && v[i] === 0) i++; return i >= v.length ? 0 : (v.length - i - 1) * 8 + (32 - Math.clz32(v[i])); }

export function parseDer(b) {
  try {
    const [, cs, ce] = tlv(b, 0);
    const top = children(b, cs, ce);
    const [, ts, te] = top[0], sigalg = top[1];
    const f = children(b, ts, te);
    const i = f[0][0] === 0xa0 ? 1 : 0;
    const serial = hex(b.subarray(f[i][1], f[i][2]));
    const [issuer, validity, subject, spki] = [f[i + 2], f[i + 3], f[i + 4], f[i + 5]];
    const [[t1, a1, b1], [t2, a2, b2]] = children(b, validity[1], validity[2]);
    const sa = children(b, sigalg[1], sigalg[2])[0];
    const sig = oid(b.subarray(sa[1], sa[2]));
    const [alg, bits] = children(b, spki[1], spki[2]);
    const algKids = children(b, alg[1], alg[2]);
    const kt = oid(b.subarray(algKids[0][1], algKids[0][2]));
    let keyType = OIDS[kt] || kt, keyBits = 0, curve = null;
    if (keyType === "RSA") {
      const inner = b.subarray(bits[1] + 1, bits[2]);
      const [, ks, ke] = tlv(inner, 0);
      const n = children(inner, ks, ke)[0];
      keyBits = intBits(inner.subarray(n[1], n[2]));
    } else if (keyType === "EC" && algKids.length > 1 && algKids[1][0] === 0x06) {
      const cid = oid(b.subarray(algKids[1][1], algKids[1][2]));
      [curve, keyBits] = CURVES[cid] || [cid, 0];
    } else if (keyType === "Ed25519") keyBits = 256;
    else if (keyType === "Ed448") keyBits = 456;
    const cert = {
      subject: name(b, subject[1], subject[2]), issuer: name(b, issuer[1], issuer[2]), serial,
      not_before: time(t1, b.subarray(a1, b1)), not_after: time(t2, b.subarray(a2, b2)),
      sig_alg: OIDS[sig] || sig, key_type: keyType, key_bits: keyBits, curve,
      san_dns: [], san_ip: [], is_ca: false,
      subject_raw: hex(b.subarray(subject[1], subject[2])), issuer_raw: hex(b.subarray(issuer[1], issuer[2])),
      sha256: "", der: b,
    };
    for (const [t, s, e] of f.slice(i + 6)) {
      if (t !== 0xa3) continue;
      const [, ss, se] = children(b, s, e)[0];
      for (const [, xs, xe] of children(b, ss, se)) {
        const parts = children(b, xs, xe);
        const xid = oid(b.subarray(parts[0][1], parts[0][2]));
        const val = parts[parts.length - 1];
        if (xid === "2.5.29.17") {
          const [, qs, qe] = tlv(b, val[1]);
          for (const [gt, gs, ge] of children(b, qs, qe)) {
            if (gt === 0x82) cert.san_dns.push(String.fromCharCode(...b.subarray(gs, ge)));
            else if (gt === 0x87) {
              const raw = b.subarray(gs, ge);
              cert.san_ip.push(raw.length === 4 ? [...raw].join(".")
                : Array.from({ length: raw.length / 2 }, (_, k) => hex(raw.subarray(2 * k, 2 * k + 2))).join(":"));
            }
          }
        } else if (xid === "2.5.29.19") {
          const [, qs, qe] = tlv(b, val[1]);
          const kids = children(b, qs, qe);
          cert.is_ca = !!(kids.length && kids[0][0] === 0x01 && b[kids[0][1]] !== 0);
        }
      }
    }
    return cert;
  } catch (e) {
    throw new DERError("Not a valid X.509 certificate (the PEM block is damaged or isn't a certificate).");
  }
}

const PEM_RE = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----/g;
export function parsePem(text) {
  return [...text.matchAll(PEM_RE)].map((m) => parseDer(Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) => c.charCodeAt(0))));
}
export async function fingerprint(cert) {
  const h = await crypto.subtle.digest("SHA-256", cert.der);
  return hex(new Uint8Array(h));
}

export const selfSigned = (c) => c.subject_raw === c.issuer_raw;
export const label = (c, which = "subject") => { const n = c[which]; return n.CN || n.O || n.OU || "(no name)"; };
export const role = (chain, i) => (i === 0 ? "leaf" : selfSigned(chain[i]) ? "root" : "intermediate");
export const daysLeft = (c, now) => Math.floor((c.not_after - now) / DAY);

function normIp(s) {
  s = s.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split(".").every((x) => +x <= 255) ? s.split(".").map(Number).join(".") : null;
  if (!s.includes(":") || !/^[0-9a-f:]+$/i.test(s)) return null;
  const [h, t] = s.split("::");
  if (s.split("::").length > 2) return null;
  const a = h ? h.split(":") : [], bb = t !== undefined ? (t ? t.split(":") : []) : [];
  const fill = t !== undefined ? Array(8 - a.length - bb.length).fill("0") : [];
  const all = [...a, ...fill, ...bb];
  return all.length === 8 ? all.map((x) => parseInt(x, 16).toString(16)).join(":") : null;
}

export function hostMatches(cert, host) {
  host = host.toLowerCase().replace(/\.$/, "");
  const ip = normIp(host);
  if (ip !== null) return cert.san_ip.some((x) => normIp(x) === ip);
  const names = cert.san_dns.length ? cert.san_dns : ("CN" in cert.subject ? [cert.subject.CN] : []);
  for (let n of names) {
    n = n.toLowerCase().replace(/\.$/, "");
    if (n === host) return true;
    if (n.startsWith("*.") && host.includes(".")) {
      const k = host.indexOf("."), lbl = host.slice(0, k), rest = host.slice(k + 1);
      if (rest === n.slice(2) && lbl && rest.split(".").length - 1 >= 1) return true;
    }
  }
  return false;
}

const F = (level, code, cert, message) => ({ level, code, cert, message });

export function analyze(chain, { host = null, now = Math.floor(Date.now() / 1000), warnDays = 30 } = {}) {
  const out = [];
  if (!chain.length) return { status: "fail", days_left: null, findings: [F("fail", "empty", -1, "No certificates found.")] };
  chain.forEach((c, i) => {
    const who = `${role(chain, i)} (${label(c)})`, left = daysLeft(c, now);
    if (now < c.not_before) out.push(F("fail", "not-yet-valid", i, `The ${who} isn't valid until ${day(c.not_before)}.`));
    else if (now >= c.not_after) out.push(F("fail", "expired", i, `The ${who} expired on ${day(c.not_after)} (${-left} days ago).`));
    else if (left < warnDays) out.push(F("warn", "expiring", i, `The ${who} expires in ${left} day(s), on ${day(c.not_after)}.`));
    if (c.key_type === "RSA" && c.key_bits < 2048) out.push(F("fail", "weak-key", i, `The ${who} uses a ${c.key_bits}-bit RSA key; 2048 is the minimum.`));
    else if (c.key_type === "EC" && c.key_bits > 0 && c.key_bits < 256) out.push(F("fail", "weak-key", i, `The ${who} uses a ${c.key_bits}-bit EC key; 256 is the minimum.`));
    if (WEAK_SIGS.has(c.sig_alg) && !selfSigned(c)) out.push(F("fail", "weak-signature", i,
      `The ${who} is signed with ${c.sig_alg}; SHA-1/MD5 signatures can be forged and browsers reject them.`));
  });
  const leaf = chain[0];
  if (host && !hostMatches(leaf, host)) {
    const names = [...leaf.san_dns, ...leaf.san_ip].join(", ") || leaf.subject.CN || "nothing";
    out.push(F("fail", "hostname", 0, `The certificate is for ${names}, not ${host}.`));
  }
  if (!leaf.san_dns.length && !leaf.san_ip.length) out.push(F("warn", "no-san", 0, "The certificate has no subjectAltName; modern browsers require one."));
  const life = Math.floor((leaf.not_after - leaf.not_before) / DAY);
  if (life > MAX_LEAF_DAYS && !leaf.is_ca) out.push(F("warn", "long-validity", 0,
    `Valid for ${life} days; browsers reject server certificates valid for more than ${MAX_LEAF_DAYS}.`));
  if (leaf.is_ca && chain.length > 1) out.push(F("warn", "leaf-is-ca", 0, "The first certificate is a CA certificate, not a server certificate."));
  if (chain.length === 1 && selfSigned(leaf)) out.push(F("fail", "self-signed", 0,
    "Self-signed: browsers won't trust it. Fine for a home lab; use Let's Encrypt for anything public."));
  else if (chain.length === 1) out.push(F("warn", "incomplete", -1,
    "Only the server certificate was sent. Send the intermediate too, or some clients (Android, curl) will fail."));
  for (let i = 0; i < chain.length - 1; i++)
    if (chain[i].issuer_raw !== chain[i + 1].subject_raw) out.push(F("warn", "order", i,
      `Certificate ${i + 1} (${label(chain[i])}) isn't issued by the next one (${label(chain[i + 1])}); the chain is out of order or missing an intermediate.`));
  if (chain.length > 1 && selfSigned(chain[chain.length - 1])) out.push(F("info", "root-sent", chain.length - 1,
    "The root certificate is included; clients already have it, so it's just extra bytes."));
  let status = out.reduce((w, f) => (LEVELS[f.level] > LEVELS[w] ? f.level : w), "ok");
  if (status === "info") status = "ok";
  return { status, days_left: daysLeft(leaf, now), findings: out };
}
