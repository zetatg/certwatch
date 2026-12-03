import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parsePem, analyze, fingerprint, DERError } from "../docs/certwatch.js";

const FX = new URL("./fixtures/", import.meta.url);
const PAR = JSON.parse(readFileSync(new URL("./parity.json", import.meta.url), "utf8"));
const load = (f) => parsePem(f.split("+").map((x) => readFileSync(new URL(x.endsWith(".pem") ? x : x + ".pem", FX), "utf8")).join("\n"));
const strip = ({ der, sha256, ...rest }) => rest;

test("certificate parsing matches Python", async () => {
  for (const [f, want] of Object.entries(PAR.parse)) {
    const got = load(f);
    assert.equal(got.length, want.length, f);
    got.forEach((c, i) => assert.deepEqual(strip(c), strip(want[i]), `${f}[${i}]`));
    for (let i = 0; i < got.length; i++) assert.equal(await fingerprint(got[i]), want[i].sha256, `${f}[${i}] sha256`);
  }
});

test("analysis matches Python across times and hostnames", () => {
  for (const c of PAR.analyze) {
    const got = analyze(load(c.file), { host: c.host, now: c.now, warnDays: 30 });
    assert.deepEqual(got, c.result, `${c.file} ${c.label} ${c.host}`);
  }
});

test("finds certificates inside openssl s_client output and rejects junk", () => {
  const pem = readFileSync(new URL("chain.pem", FX), "utf8");
  assert.equal(parsePem("CONNECTED(00000003)\ndepth=1 ...\n" + pem + "\n---\nSSL handshake has read 2000 bytes").length, 2);
  assert.equal(parsePem("hello").length, 0);
  assert.throws(() => parsePem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"), DERError);
});
