// crossrail-verify CLI v5 (0.2.0) tests: native support for the saved public signing-keys JSON,
// plus the CLI-level hardening carried forward from cli-v4 (offline try-all-keys, hostile-tag
// output scrubbing, Coinbase Business USDC = 6). Self-contained: reads only files in this pack,
// writes only to temporary directories. Offline only.
// Run from the pack root with either: node test/v5.test.mjs   or   node --test test/*.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const PACK = resolve(HERE, "..");
const BIN = join(PACK, "bin", "crossrail-verify.mjs");
const EXAMPLES = join(PACK, "examples");
const LIVE_KEYS = join(EXAMPLES, "signing-keys-live.json");

const canonical = await import(pathToFileURL(join(PACK, "src", "canonical.mjs")).href);
const verify = await import(pathToFileURL(join(PACK, "src", "verify.mjs")).href);
const { buildCanonical, base64urlEncode } = canonical;

const tempDir = (p) => mkdtempSync(join(tmpdir(), p));
const removeTree = (d) => rmSync(d, { recursive: true, force: true });
function run(args, opts = {}) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, args, { encoding: "utf8", cwd: opts.cwd ?? PACK, env });
}
function newKey(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  const raw = der.subarray(der.length - 32);
  return { kid, privateKey, b64url: base64urlEncode(raw), pem: publicKey.export({ type: "spki", format: "pem" }) };
}
function receiptBase(extra = {}) {
  return {
    public_id: "rct_cli_v5_01",
    rail: "coinbase",
    agent_id: "checkout-agent",
    task_id: "invoice-settlement",
    customer_ref: "example-org",
    cost_center: "ops",
    invoice_line: "coinbase-business-usdc",
    external_tx_id: "cb-ref-1",
    amount_minor: "25000000",
    currency: "USDC",
    occurred_at: "2026-12-23T18:15:00Z",
    ...extra,
  };
}
function signReceipt(fields, key, keyId) {
  const out = { ...fields, signature_alg: "Ed25519 v1", signature: base64urlEncode(sign(null, Buffer.from(buildCanonical(fields), "utf8"), key.privateKey)) };
  if (keyId !== undefined) out.key_id = keyId;
  return out;
}
function liveEntry(k, extra = {}) {
  return { kid: k.kid, alg: "Ed25519", signature_alg: "Ed25519 v1", public_key_b64url: k.b64url, status: "active", created_at: "2026-12-01T00:00:00Z", retired_at: null, ...extra };
}
function snapshot(keys) {
  return { format: "crr-keys-snapshot-v1", signature_alg: "Ed25519 v1", generated_at: "2026-12-24T17:00:00Z", key_count: keys.length,
    keys: keys.map((k) => ({ kid: k.kid, alg: "Ed25519", signature_alg: "Ed25519 v1", public_key_b64url: k.b64url, status: k.status ?? "active", created_at: "2026-12-01T00:00:00Z", retired_at: (k.status ?? "active") === "retired" ? "2026-12-20T00:00:00Z" : null })) };
}
let seq = 0;
function cliVerify(dir, receipt, keysObj, flag = "--keys-file", pre = []) {
  seq += 1;
  const rp = join(dir, "receipt-" + seq + ".json");
  const kp = join(dir, "keys-" + seq + ".json");
  writeFileSync(rp, JSON.stringify(receipt));
  writeFileSync(kp, typeof keysObj === "string" ? keysObj : JSON.stringify(keysObj));
  const r = run([...pre, BIN, rp, flag, kp, "--json"]);
  let out = null;
  try { out = JSON.parse(r.stdout); } catch { out = null; }
  return { status: r.status, out, err: r.stderr, raw: r.stdout };
}

test("v5 version is 0.2.0 everywhere and the -staged suffix is gone", () => {
  const v = run([BIN, "--version"]);
  assert.equal(v.status, 0);
  assert.equal(v.stdout.trim(), "0.2.0");
  assert.equal(JSON.parse(readFileSync(join(PACK, "package.json"), "utf8")).version, "0.2.0");
  for (const f of ["package.json", "bin/crossrail-verify.mjs", "README.md", "test/verify.test.mjs"]) {
    assert.equal(readFileSync(join(PACK, f), "utf8").includes("0.2.0-" + "staged"), false, f);
  }
  assert.match(run([BIN, "--help"]).stdout, /crossrail-verify v0\.2\.0 /);
});

test("v5 saved live signing-keys response has the observed shape and parses via --keys-file and --pubkey", () => {
  const raw = readFileSync(LIVE_KEYS, "utf8");
  const live = JSON.parse(raw);
  assert.equal(Array.isArray(live), false);
  assert.deepEqual(Object.keys(live), ["keys"]);
  assert.ok(live.keys.length >= 1);
  for (const k of live.keys) {
    assert.equal(typeof k.kid, "string");
    assert.equal(typeof k.public_key_b64url, "string");
    assert.equal(k.alg, "Ed25519");
    assert.ok(["active", "retired"].includes(k.status), k.status);
  }
  const parsed = verify.parsePublicKeyInput(raw);
  assert.equal(parsed.kind, "keyring");
  assert.equal(parsed.source, "signing-keys");
  assert.deepEqual([...parsed.keys.keys()], live.keys.map((k) => k.kid));
  const stranger = newKey("k-stranger");
  const dir = tempDir("crr-v5-live-");
  try {
    for (const flag of ["--keys-file", "--pubkey"]) {
      const res = cliVerify(dir, signReceipt(receiptBase(), stranger), raw, flag);
      assert.equal(res.status, 1, flag + " " + res.raw + res.err);
      assert.equal(res.out.code, "INVALID_SIGNATURE", flag);
      const withId = cliVerify(dir, signReceipt(receiptBase(), stranger, live.keys[0].kid), raw, flag);
      assert.equal(withId.status, 1, flag);
      assert.equal(withId.out.code, "INVALID_SIGNATURE", flag);
      const unknown = cliVerify(dir, signReceipt(receiptBase(), stranger, "k-not-listed"), raw, flag);
      assert.equal(unknown.out.code, "UNKNOWN_KEY_ID", flag);
    }
  } finally { removeTree(dir); }
});

test("v5 one-shot flow: saved signing-keys shape verifies a receipt signed by a listed key, with and without key_id", () => {
  const live = JSON.parse(readFileSync(LIVE_KEYS, "utf8"));
  const signer = newKey(live.keys[0].kid);
  const older = { ...newKey("k-older-retired"), status: "retired" };
  const saved = { keys: [liveEntry(signer), liveEntry(older, { status: "retired", retired_at: "2026-12-20T00:00:00Z" })] };
  const dir = tempDir("crr-v5-shot-");
  try {
    for (const flag of ["--keys-file", "--pubkey"]) {
      const a = cliVerify(dir, signReceipt(receiptBase(), signer, signer.kid), saved, flag);
      assert.equal(a.status, 0, a.raw + a.err);
      assert.equal(a.out.code, "VALID");
      assert.equal(a.out.key_id_source, "receipt");
      const b = cliVerify(dir, signReceipt(receiptBase(), older), saved, flag);
      assert.equal(b.status, 0, b.raw + b.err);
      assert.equal(b.out.key_id, older.kid);
      assert.equal(b.out.key_id_source, "matched_by_trying_all_keys");
    }
  } finally { removeTree(dir); }
});

test("v5 bare array format and { keys: [...] } object format both verify; key_id and public_key aliases work", () => {
  const k = newKey("k-bare");
  const dir = tempDir("crr-v5-bare-");
  try {
    const formats = [{ keys: [liveEntry(k)] }, [liveEntry(k)], { keys: [{ key_id: k.kid, public_key: k.b64url, status: "active" }] }, [{ key_id: k.kid, public_key: k.b64url }]];
    for (const fmt of formats) {
      for (const receipt of [signReceipt(receiptBase(), k, k.kid), signReceipt(receiptBase(), k)]) {
        const r = cliVerify(dir, receipt, fmt);
        assert.equal(r.status, 0, JSON.stringify(fmt).slice(0, 40) + " " + r.raw + r.err);
        assert.equal(r.out.code, "VALID");
        assert.equal(r.out.key_id, k.kid);
      }
    }
    assert.equal(verify.parsePublicKeyInput(JSON.stringify([liveEntry(k)])).source, "signing-keys");
  } finally { removeTree(dir); }
});

test("v5 revoked keys (status revoked, revoked true, revoked_at set) are ignored and cannot verify a receipt", () => {
  const good = newKey("k-good");
  const bad = newKey("k-revoked");
  const dir = tempDir("crr-v5-rev-");
  try {
    const markers = [{ status: "revoked" }, { status: "REVOKED" }, { revoked: true }, { revoked_at: "2026-12-22T00:00:00Z" }, { status: "active", revoked_at: "2026-12-22T00:00:00Z" }];
    for (const m of markers) {
      for (const wrap of [(e) => ({ keys: e }), (e) => e]) {
        const list = wrap([liveEntry(good), liveEntry(bad, m)]);
        const parsed = verify.parsePublicKeyInput(JSON.stringify(list));
        assert.deepEqual([...parsed.keys.keys()], [good.kid], JSON.stringify(m));
        const named = cliVerify(dir, signReceipt(receiptBase(), bad, bad.kid), list);
        assert.equal(named.status, 1, JSON.stringify(m));
        assert.equal(named.out.code, "UNKNOWN_KEY_ID", JSON.stringify(m));
        const unnamed = cliVerify(dir, signReceipt(receiptBase(), bad), list);
        assert.equal(unnamed.status, 1, JSON.stringify(m));
        assert.equal(unnamed.out.code, "INVALID_SIGNATURE", JSON.stringify(m));
        const ok = cliVerify(dir, signReceipt(receiptBase(), good), list);
        assert.equal(ok.status, 0, ok.raw + ok.err);
      }
      const only = cliVerify(dir, signReceipt(receiptBase(), bad), { keys: [liveEntry(bad, m)] });
      assert.equal(only.status, 2, JSON.stringify(m) + " " + only.err);
      assert.match(only.err, /no valid/);
    }
    const unk = verify.parsePublicKeyInput(JSON.stringify({ keys: [liveEntry(good), liveEntry(bad, { status: "pending" })] }));
    assert.deepEqual([...unk.keys.keys()], [good.kid]);
    const vo = verify.parsePublicKeyInput(JSON.stringify({ keys: [liveEntry(bad, { status: "verify-only" })] }));
    assert.deepEqual([...vo.keys.keys()], [bad.kid]);
  } finally { removeTree(dir); }
});

test("v5 100-key cap is enforced across signing-keys, bare array, keyring and snapshot formats", () => {
  const mk = (n) => Array.from({ length: n }, (_, i) => newKey("k-" + String(i).padStart(3, "0")));
  const k100 = mk(100);
  const k101 = mk(101);
  const ring = (ks) => Object.fromEntries(ks.map((k) => [k.kid, k.b64url]));
  assert.equal(verify.parsePublicKeyInput(JSON.stringify({ keys: k100.map((k) => liveEntry(k)) })).keys.size, 100);
  assert.equal(verify.parsePublicKeyInput(JSON.stringify(k100.map((k) => liveEntry(k)))).keys.size, 100);
  assert.equal(verify.parsePublicKeyInput(JSON.stringify(ring(k100))).keys.size, 100);
  assert.equal(verify.parsePublicKeyInput(JSON.stringify(snapshot(k100))).keys.size, 100);
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify({ keys: k101.map((k) => liveEntry(k)) })), /more than 100 keys/);
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify(k101.map((k) => liveEntry(k)))), /more than 100 keys/);
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify(ring(k101))), /more than 100 keys/);
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify(snapshot(k101))), /more than 100 keys/);
  const mixed = k101.map((k, i) => liveEntry(k, i < 2 ? { status: "revoked" } : {}));
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify({ keys: mixed })), /more than 100 keys/);
  const dir = tempDir("crr-v5-cap-");
  try {
    const r = cliVerify(dir, signReceipt(receiptBase(), k101[0]), { keys: k101.map((k) => liveEntry(k)) });
    assert.equal(r.status, 2);
    assert.match(r.err, /more than 100 keys/);
    const ok = cliVerify(dir, signReceipt(receiptBase(), k100[42]), { keys: k100.map((k) => liveEntry(k)) });
    assert.equal(ok.status, 0, ok.raw + ok.err);
    assert.equal(ok.out.key_id, k100[42].kid);
  } finally { removeTree(dir); }
});

test("v5 existing keyring and crr-keys-snapshot-v1 formats still work unchanged", () => {
  const a = newKey("k-active");
  const r = { ...newKey("k-retired"), status: "retired" };
  const rev = { ...newKey("k-rev"), status: "revoked" };
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), a, "k-active"), JSON.stringify({ "k-active": a.b64url })).ok, true);
  const snap = verify.parsePublicKeyInput(JSON.stringify(snapshot([a, r, rev])));
  assert.equal(snap.source, "snapshot");
  assert.deepEqual([...snap.keys.keys()].sort(), ["k-active", "k-retired"]);
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify({ format: "crr-keys-other-v9", keys: [liveEntry(a)] })), /Unsupported keys file format/);
  assert.throws(() => verify.parsePublicKeyInput("[]"), /no valid/);
  assert.throws(() => verify.parsePublicKeyInput("{not json"), /malformed/);
});

test("v5 offline verification with the saved signing-keys shape makes zero network calls", () => {
  const dir = tempDir("crr-v5-net-");
  try {
    const guard = join(dir, "no-net.mjs");
    writeFileSync(guard, [
      "const boom = () => { throw new Error('network call attempted'); };",
      "globalThis.fetch = boom;",
      "const net = await import('node:net'); net.default.connect = boom; net.default.createConnection = boom; net.Socket.prototype.connect = boom;",
      "const tls = await import('node:tls'); tls.default.connect = boom;",
      "const dns = await import('node:dns'); dns.default.lookup = boom; dns.promises.lookup = boom;",
    ].join("\n") + "\n");
    const pre = ["--import", pathToFileURL(guard).href];
    const trip = run([...pre, BIN, "rct_guard_probe", "--online"]);
    assert.notEqual(trip.status, 0);
    assert.match(trip.stderr + trip.stdout, /network call attempted|TIMEOUT|network/i);
    const k = newKey("k-net");
    for (const fmt of [{ keys: [liveEntry(k)] }, [liveEntry(k)], readFileSync(LIVE_KEYS, "utf8")]) {
      const r = cliVerify(dir, signReceipt(receiptBase(), k), fmt, "--keys-file", pre);
      assert.equal(r.err.includes("network call attempted"), false, r.err);
      if (typeof fmt === "string") assert.equal(r.status, 1);
      else { assert.equal(r.status, 0, r.raw + r.err); assert.equal(r.out.code, "VALID"); }
    }
  } finally { removeTree(dir); }
});

test("cli-v4 examples verify, coinbase example is USDC with 6 decimals, tampered example fails", () => {
  const pub = join(EXAMPLES, "test-pubkey.pem");
  for (const f of ["x402-base-usdc.json", "stripe-payment-usd.json", "coinbase-business-usdc.json"]) {
    const r = run([BIN, join(EXAMPLES, f), "--pubkey", pub, "--json"]);
    assert.equal(r.status, 0, f + " " + r.stdout + r.stderr);
    assert.equal(JSON.parse(r.stdout).code, "VALID", f);
  }
  const cb = JSON.parse(readFileSync(join(EXAMPLES, "coinbase-business-usdc.json"), "utf8"));
  assert.equal(cb.currency, "USDC");
  assert.equal(existsSync(join(EXAMPLES, "coinbase-business-usd.json")), false);
  const good = run([BIN, join(EXAMPLES, "coinbase-business-usdc.json"), "--pubkey", pub, "--json"]);
  assert.equal(JSON.parse(good.stdout).amount_display, "25.000000 USDC");
  const bad = run([BIN, join(EXAMPLES, "tampered-amount.json"), "--pubkey", pub, "--json"]);
  assert.notEqual(bad.status, 0);
  assert.equal(JSON.parse(bad.stdout).code, "INVALID_SIGNATURE");
});

test("G-A1 try-all-keys fallback: accepts exactly one match, rejects zero, more than one, wrong key_id, empty keyset, tampered, missing key", () => {
  const active = newKey("k-active");
  const retired = { ...newKey("k-retired"), status: "retired" };
  const stranger = newKey("k-stranger");
  const both = JSON.stringify(snapshot([active, retired]));
  const one = verify.verifyReceiptOffline(signReceipt(receiptBase(), retired), both);
  assert.equal(one.ok, true); assert.equal(one.key_id, "k-retired"); assert.equal(one.key_id_source, "matched_by_trying_all_keys");
  const withId = verify.verifyReceiptOffline(signReceipt(receiptBase(), active, "k-active"), both);
  assert.equal(withId.ok, true); assert.equal(withId.key_id_source, "receipt");
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), stranger), both).code, "INVALID_SIGNATURE");
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), retired, "k-active"), both).code, "INVALID_SIGNATURE");
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), stranger, "k-stranger"), both).code, "UNKNOWN_KEY_ID");
  assert.throws(() => verify.parsePublicKeyInput(JSON.stringify({ format: "crr-keys-snapshot-v1", keys: [] })), /no valid/);
  assert.throws(() => verify.parsePublicKeyInput("{}"), /no valid/);
  assert.equal(verify.verifyReceiptOffline({ ...signReceipt(receiptBase(), retired), amount_minor: "25000001" }, both).code, "INVALID_SIGNATURE");
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), retired), JSON.stringify(snapshot([active]))).code, "INVALID_SIGNATURE");
  const dup = newKey("k-one");
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), dup), JSON.stringify({ "k-one": dup.b64url, "k-two": dup.b64url })).code, "AMBIGUOUS_KEY");
  const liveBoth = JSON.stringify({ keys: [liveEntry(active), liveEntry(retired, { status: "retired" })] });
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), retired), liveBoth).key_id, "k-retired");
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), stranger), liveBoth).code, "INVALID_SIGNATURE");
  const dupLive = JSON.stringify([liveEntry(dup), liveEntry({ ...dup, kid: "k-two" })]);
  assert.equal(verify.verifyReceiptOffline(signReceipt(receiptBase(), dup), dupLive).code, "AMBIGUOUS_KEY");
});

const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
test("G-B2 --json and text output strip bidi and control characters; signatures verify on original raw bytes", () => {
  const dir = tempDir("crr-v5-bidi-");
  try {
    const key = newKey("k-active");
    const hostile = receiptBase({ agent_id: "agent\u202egnp.exe", task_id: "task\u001b[31m", customer_ref: "cust\u2066omer", cost_center: "cc\u0000x", invoice_line: "line\u061c" });
    const signed = signReceipt(hostile, key, "k-active");
    const rp = join(dir, "hostile.json");
    writeFileSync(rp, JSON.stringify(signed));
    const kp = join(dir, "keys.json");
    writeFileSync(kp, JSON.stringify({ keys: [liveEntry(key)] }));
    const js = run([BIN, rp, "--keys-file", kp, "--json"]);
    assert.equal(js.status, 0, js.stdout + js.stderr);
    assert.equal(UNSAFE.test(js.stdout), false);
    assert.equal(js.stdout.includes("\\u202e"), false);
    assert.equal(JSON.parse(js.stdout).agent, "agentgnp.exe");
    const text = run([BIN, rp, "--keys-file", kp]);
    assert.equal(text.status, 0);
    assert.equal(UNSAFE.test(text.stdout), false);
    const batchPath = join(dir, "batch.jsonl");
    writeFileSync(batchPath, JSON.stringify(signed) + "\n");
    const batch = run([BIN, "--batch", batchPath, "--keys-file", kp, "--json"]);
    assert.equal(batch.status, 0, batch.stdout + batch.stderr);
    assert.equal(UNSAFE.test(batch.stdout), false);
    const overSanitized = base64urlEncode(sign(null, Buffer.from(buildCanonical({ ...hostile, agent_id: "agentgnp.exe" }), "utf8"), key.privateKey));
    assert.equal(verify.verifyReceiptOffline({ ...signed, signature: overSanitized }, key.pem).code, "INVALID_SIGNATURE");
  } finally { removeTree(dir); }
});

test("G-C1 wording and fixtures say Coinbase Business USDC 6 decimals (0.000001 USDC)", () => {
  for (const f of ["README.md", "src/verify.mjs"]) {
    const s = readFileSync(join(PACK, f), "utf8");
    assert.equal(/Coinbase Business[^\n]{0,60}(2-decimal|2 decimal)/.test(s), false, f);
    assert.equal(/Coinbase Business,? USD\b|Coinbase Business USD\b/.test(s), false, f);
    assert.match(s, /USDC/, f);
  }
  assert.match(readFileSync(join(PACK, "src", "verify.mjs"), "utf8"), /Coinbase Business uses 6-decimal 0\.000001 USDC precision\./);
});

test("suite is self-contained and K-7 clean: no hardcoded project refs or paths outside this pack", () => {
  const self = readFileSync(fileURLToPath(import.meta.url), "utf8");
  assert.equal(self.includes("/workspace/" + "lunareth"), false);
  assert.equal(/sb-project-ref/.test(readFileSync(LIVE_KEYS, "utf8")), false);
});
