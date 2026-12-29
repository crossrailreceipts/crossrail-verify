import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildCanonical,
  CanonicalError,
  formatAmountMinor,
  sha256Hex,
  base64urlEncode,
  SIGNATURE_ALG,
} from "../src/canonical.mjs";
import {
  DEFAULT_API_BASE,
  verifyReceiptOffline,
  verifyReceiptOnline,
  verifyBatch,
  parseSinglePublicKey,
  parsePublicKeyInput,
} from "../src/verify.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_DIR = resolve(__dirname, "..");
const BIN = resolve(CLI_DIR, "bin/crossrail-verify.mjs");
const EXAMPLES = resolve(CLI_DIR, "examples");

function createKeyFixtures() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const jwk = publicKey.export({ format: "jwk" });
  const der = publicKey.export({ type: "spki", format: "der" });
  const raw32 = der.subarray(der.length - 32);
  const hex = raw32.toString("hex");
  const b64url = base64urlEncode(raw32);
  const b64 = raw32.toString("base64");
  return { publicKey, privateKey, pem, jwk, raw32, hex, b64url, b64 };
}

function signReceipt(fields, privateKey) {
  const canonical = buildCanonical(fields);
  const sig = base64urlEncode(sign(null, Buffer.from(canonical, "utf8"), privateKey));
  return { ...fields, signature_alg: SIGNATURE_ALG, signature: sig };
}

test("canonical v1 serialization matches exact pipe-delimited field order and Z-time normalization", () => {
  const canonical = buildCanonical({
    public_id: "rct_test_001",
    rail: "x402",
    agent_id: "agent-a",
    task_id: "task-1",
    customer_ref: "cust-1",
    cost_center: "cc-1",
    invoice_line: "line-1",
    external_tx_id: "tx-1",
    amount_minor: "1500000",
    currency: "USDC",
    occurred_at: "2026-12-23T12:00:00-06:00",
  });
  assert.equal(
    canonical,
    "Ed25519 v1|rct_test_001|x402|agent-a|task-1|cust-1|cc-1|line-1|tx-1|1500000|USDC|2026-12-23T18:00:00Z"
  );
});

test("canonical v1 accepts export aliases and rejects conflicting alias/canonical pairs", () => {
  const fromExport = buildCanonical({
    public_id: "rct_alias_001",
    rail: "coinbase",
    agent: "agent-b",
    task: "t2",
    customer: "c2",
    tx_reference: "cb-ref-2",
    amount_minor: 25000000,
    currency: "USDC",
    occurred_at: "2026-12-23T18:00:00.000Z",
  });
  assert.equal(
    fromExport,
    "Ed25519 v1|rct_alias_001|coinbase|agent-b|t2|c2|||cb-ref-2|25000000|USDC|2026-12-23T18:00:00Z"
  );

  assert.throws(
    () => buildCanonical({
      public_id: "rct_conflict",
      rail: "stripe",
      agent_id: "agent-a",
      agent: "agent-b",
      amount_minor: "100",
      currency: "USD",
      occurred_at: "2026-12-23T18:00:00Z",
    }),
    CanonicalError
  );
});

test("canonical v1 rejects pipes, non-zero fractional seconds, leading whitespace, and invalid rail", () => {
  assert.throws(() => buildCanonical({
    public_id: "rct_bad",
    rail: "x402",
    agent_id: "bad|agent",
    amount_minor: "100",
    currency: "USDC",
    occurred_at: "2026-12-23T18:00:00Z",
  }), CanonicalError);

  assert.throws(() => buildCanonical({
    public_id: "rct_bad",
    rail: "x402",
    agent_id: "agent-a",
    amount_minor: "100",
    currency: "USDC",
    occurred_at: "2026-12-23T18:00:00.123Z",
  }), CanonicalError);

  assert.throws(() => buildCanonical({
    public_id: "rct_bad",
    rail: "paypal",
    agent_id: "agent-a",
    amount_minor: "100",
    currency: "USD",
    occurred_at: "2026-12-23T18:00:00Z",
  }), CanonicalError);
});

test("formatAmountMinor enforces 6-decimal USDC, 2-decimal USD, 0-decimal JPY, and unknown currency fallback", () => {
  assert.equal(formatAmountMinor("1", "USDC"), "0.000001 USDC");
  assert.equal(formatAmountMinor("1500000", "USDC"), "1.500000 USDC");
  assert.equal(formatAmountMinor("2500", "USD"), "25.00 USD");
  assert.equal(formatAmountMinor("500", "JPY"), "500 JPY");
  assert.equal(formatAmountMinor("42", "ETH"), "42 (minor units) ETH");
});

test("offline verification succeeds across all 3 rails and all public key formats (PEM, JWK, hex, base64url, base64, keyring)", () => {
  const keys = createKeyFixtures();
  const rails = [
    { public_id: "rct_x402_1", rail: "x402", agent: "a1", amount_minor: "1000000", currency: "USDC", occurred_at: "2026-12-23T18:00:00Z", expected: "1.000000 USDC" },
    { public_id: "rct_cb_1", rail: "coinbase", agent: "a2", amount_minor: "12340000", currency: "USDC", occurred_at: "2026-12-23T18:05:00Z", expected: "12.340000 USDC" },
    { public_id: "rct_st_1", rail: "stripe", agent: "a3", amount_minor: "9900", currency: "USD", occurred_at: "2026-12-23T18:10:00Z", expected: "99.00 USD" },
  ];

  for (const r of rails) {
    const signed = signReceipt(r, keys.privateKey);
    signed.key_id = "k-2026-12";
    signed.signed_payload_hash = sha256Hex(buildCanonical(r));

    for (const pub of [keys.pem, keys.jwk, JSON.stringify(keys.jwk), keys.hex, keys.b64url, keys.b64, JSON.stringify({ "k-2026-12": keys.b64url })]) {
      const res = verifyReceiptOffline(signed, pub);
      assert.equal(res.ok, true, `Expected ok for rail=${r.rail}`);
      assert.equal(res.code, "VALID");
      assert.equal(res.amount_display, r.expected);
    }
  }
});

test("offline verification fails closed on tampered amount, tampered metadata, wrong key, bad hash, and missing signature", () => {
  const keysA = createKeyFixtures();
  const keysB = createKeyFixtures();
  const base = {
    public_id: "rct_tamper_test",
    rail: "x402",
    agent: "agent-x",
    cost_center: "cc-100",
    amount_minor: "1500000",
    currency: "USDC",
    occurred_at: "2026-12-23T18:00:00Z",
  };
  const signed = signReceipt(base, keysA.privateKey);

  // Tampered amount
  const badAmt = verifyReceiptOffline({ ...signed, amount_minor: "1500001" }, keysA.pem);
  assert.equal(badAmt.ok, false);
  assert.equal(badAmt.code, "INVALID_SIGNATURE");

  // Tampered metadata (cost_center)
  const badMeta = verifyReceiptOffline({ ...signed, cost_center: "cc-999" }, keysA.pem);
  assert.equal(badMeta.ok, false);
  assert.equal(badMeta.code, "INVALID_SIGNATURE");

  // Wrong public key
  const wrongKey = verifyReceiptOffline(signed, keysB.pem);
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.code, "INVALID_SIGNATURE");

  // Mismatched signed_payload_hash
  const badHash = verifyReceiptOffline({ ...signed, signed_payload_hash: "0".repeat(64) }, keysA.pem);
  assert.equal(badHash.ok, false);
  assert.equal(badHash.code, "PAYLOAD_HASH_MISMATCH");

  // Missing signature
  const noSig = verifyReceiptOffline(base, keysA.pem);
  assert.equal(noSig.ok, false);
  assert.equal(noSig.code, "INVALID_SIGNATURE_FORMAT");

  // Unknown key_id in keyring
  const unknownKey = verifyReceiptOffline({ ...signed, key_id: "k-missing" }, JSON.stringify({ "k-other": keysA.b64url }));
  assert.equal(unknownKey.ok, false);
  assert.equal(unknownKey.code, "UNKNOWN_KEY_ID");

  // Bad public key format throws
  assert.throws(() => parseSinglePublicKey("not-a-valid-key"));
  assert.throws(() => parsePublicKeyInput("{}"));
});

test("online verification handles 200 valid, 200 invalid, 404, 410, 429, 500, and timeout deterministically", async () => {
  const mkFetch = (status, body) => async () => ({
    status,
    async json() { return body; },
  });

  const valid = await verifyReceiptOnline("rct_online_ok", {
    fetchImpl: mkFetch(200, {
      signature_valid: true,
      signed_record: {
        public_id: "rct_online_ok",
        rail: "x402",
        amount_minor: "2500000",
        currency: "USDC",
        occurred_at: "2026-12-23T18:00:00Z",
        agent: "agent-online",
      },
      unsigned_status: { source_type: "lunareth_read_onchain", refund_status: "not_tracked" },
    }),
  });
  assert.equal(valid.ok, true);
  assert.equal(valid.code, "VALID");
  assert.equal(valid.amount_display, "2.500000 USDC");

  const invalid = await verifyReceiptOnline("rct_online_bad", {
    fetchImpl: mkFetch(200, { signature_valid: false }),
  });
  assert.equal(invalid.ok, false);
  assert.equal(invalid.code, "INVALID_SIGNATURE");
  assert.equal(invalid.network_error, false);

  const notFound = await verifyReceiptOnline("rct_missing", {
    fetchImpl: mkFetch(404, { record_status: "not_available" }),
  });
  assert.equal(notFound.ok, false);
  assert.equal(notFound.code, "NOT_AVAILABLE");

  const withdrawn = await verifyReceiptOnline("rct_gone", {
    fetchImpl: mkFetch(410, { record_status: "withdrawn_by_issuer", deleted_at: "2026-12-23T19:00:00Z" }),
  });
  assert.equal(withdrawn.ok, false);
  assert.equal(withdrawn.code, "WITHDRAWN");

  const rateLimited = await verifyReceiptOnline("rct_rl", {
    fetchImpl: mkFetch(429, {}),
  });
  assert.equal(rateLimited.ok, false);
  assert.equal(rateLimited.code, "RATE_LIMITED");
  assert.equal(rateLimited.network_error, true);

  const serverErr = await verifyReceiptOnline("rct_500", {
    fetchImpl: mkFetch(500, {}),
  });
  assert.equal(serverErr.ok, false);
  assert.equal(serverErr.code, "UNEXPECTED_RESPONSE");
  assert.equal(serverErr.network_error, true);

  const timedOut = await verifyReceiptOnline("rct_timeout", {
    fetchImpl: async () => {
      const e = new Error("Aborted");
      e.name = "TimeoutError";
      throw e;
    },
  });
  assert.equal(timedOut.ok, false);
  assert.equal(timedOut.code, "TIMEOUT");
  assert.equal(timedOut.network_error, true);
});

test("batch verification summarizes mixed pass/fail cleanly", async () => {
  const pubPem = await readFile(resolve(EXAMPLES, "test-pubkey.pem"), "utf8");
  const good = JSON.parse(await readFile(resolve(EXAMPLES, "x402-base-usdc.json"), "utf8"));
  const bad = JSON.parse(await readFile(resolve(EXAMPLES, "tampered-amount.json"), "utf8"));

  const batch = await verifyBatch(
    [{ source: "good.json", receipt: good }, { source: "bad.json", receipt: bad }],
    (r) => verifyReceiptOffline(r, pubPem)
  );
  assert.equal(batch.ok, false);
  assert.equal(batch.total, 2);
  assert.equal(batch.passed, 1);
  assert.equal(batch.failed, 1);
});

test("CLI subprocess returns exit 0 on valid fixtures, exit 1 on tampered, exit 2 on usage error", () => {
  const pub = resolve(EXAMPLES, "test-pubkey.pem");

  // 1. Valid x402 fixture (--json)
  const out = execFileSync(process.execPath, [BIN, resolve(EXAMPLES, "x402-base-usdc.json"), "--pubkey", pub, "--json"], {
    encoding: "utf8",
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.code, "VALID");
  assert.equal(parsed.amount_display, "1.500000 USDC");

  // 2. Valid JSONL batch
  const batchOut = execFileSync(process.execPath, [BIN, "--batch", resolve(EXAMPLES, "batch-sample.jsonl"), "--pubkey", pub, "--json"], {
    encoding: "utf8",
  });
  const batchParsed = JSON.parse(batchOut);
  assert.equal(batchParsed.ok, true);
  assert.equal(batchParsed.passed, 3);
  assert.equal(batchParsed.failed, 0);

  // 3. Tampered fixture -> exit code 1
  let tamperedCode = 0;
  try {
    execFileSync(process.execPath, [BIN, resolve(EXAMPLES, "tampered-amount.json"), "--pubkey", pub], {
      encoding: "utf8",
    });
  } catch (err) {
    tamperedCode = err.status;
  }
  assert.equal(tamperedCode, 1);

  // 4. Usage error (missing mode) -> exit code 2
  let usageCode = 0;
  try {
    execFileSync(process.execPath, [BIN, resolve(EXAMPLES, "x402-base-usdc.json")], {
      encoding: "utf8",
    });
  } catch (err) {
    usageCode = err.status;
  }
  assert.equal(usageCode, 2);
});

test("DEFAULT_API_BASE points to live public receipts-verify route and batch malformed JSON exits with code 2", async () => {
  assert.equal(DEFAULT_API_BASE, "https://api.crossrailreceipts.com/functions/v1/receipts-verify");

  const pub = resolve(EXAMPLES, "test-pubkey.pem");
  const dir = await mkdtemp(resolve(tmpdir(), "crossrail-verify-bad-"));
  const badJsonl = resolve(dir, "bad.jsonl");
  await writeFile(badJsonl, "{not valid json\n", "utf8");
  let code = 0;
  let stderr = "";
  try {
    execFileSync(process.execPath, [BIN, "--batch", badJsonl, "--pubkey", pub], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    code = err.status;
    stderr = String(err.stderr || "");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  assert.equal(code, 2);
  assert.match(stderr, /Malformed JSON/);
});

test("Legal B2: --help prints the signature meaning note and exits 0", () => {
  const out = execFileSync(process.execPath, [BIN, "--help"], { encoding: "utf8" });
  assert.match(out, /Note: VALID means the signature matches the recorded fields\. It does not prove payment settlement, finality, or that the payment was not reversed\./);
  assert.match(out, /crossrail-verify v0\.2\.1\b/);
});

test("Legal B2: cli README includes the What a valid signature means section verbatim", async () => {
  const readme = await readFile(resolve(CLI_DIR, "README.md"), "utf8");
  assert.ok(readme.includes("## What a valid signature means"));
  assert.ok(readme.includes("It does not prove that a payment is final, settled, not refunded or reversed, or lawful. It is not tax, legal, or accounting advice."));
  assert.ok(readme.includes("crossrail-verify is read-only. It never holds, receives, or moves funds."));
  assert.ok(readme.indexOf("## What a valid signature means") < readme.indexOf("## License"));
});
