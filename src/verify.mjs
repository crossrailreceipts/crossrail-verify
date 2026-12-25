// Offline and online Ed25519 receipt verification for Cross Rail Receipts.
// Fail-closed: any malformed key, signature, payload, or HTTP response returns ok: false.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  buildCanonical,
  CanonicalError,
  CURRENCY_DECIMALS,
  formatAmountMinor,
  ISO_Z_PATTERN,
  KEY_ID_PATTERN,
  PUBLIC_ID_PATTERN,
  sha256Hex,
  SIGNATURE_ALG,
  validateFields,
  base64urlDecode,
} from "./canonical.mjs";

export const DEFAULT_API_BASE = "https://api.crossrailreceipts.com/functions/v1/receipts-verify";
export const DEFAULT_TIMEOUT_MS = 10_000;
export const KEYS_SNAPSHOT_FORMAT = "crr-keys-snapshot-v1";
/** Upper bound on keys tried offline (matches MAX_PUBLIC_SIGNING_KEYS in the live signing-keys view). */
export const MAX_OFFLINE_KEYS = 100;

// RFC 8410 SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
const SPKI_ED25519_PREFIX = Buffer.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

const RAIL_PRECISION_NOTES = Object.freeze({
  x402: "x402 Base mainnet uses 6-decimal 0.000001 USDC precision.",
  coinbase: "Coinbase Business uses 6-decimal 0.000001 USDC precision.",
  stripe: "Stripe USD receipts use 2-decimal 0.01 USD precision.",
});

/**
 * Wrap a raw 32-byte Ed25519 public key into a Node KeyObject.
 * @param {Uint8Array | Buffer} rawBytes
 */
function rawEd25519ToKeyObject(rawBytes) {
  if (!rawBytes || rawBytes.length !== 32) {
    throw new Error("Raw Ed25519 public key must be exactly 32 bytes");
  }
  const der = Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(rawBytes)]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/**
 * Parse a single Ed25519 public key from PEM SPKI, JWK object/string,
 * raw 32-byte base64url (43 chars), base64 (44 chars), or hex (64 chars).
 * @param {string | object} input
 */
export function parseSinglePublicKey(input) {
  if (input && typeof input === "object" && !Array.isArray(input)) {
    if (input.kty === "OKP" && input.crv === "Ed25519" && typeof input.x === "string") {
      const keyObj = createPublicKey({ key: input, format: "jwk" });
      if (keyObj.asymmetricKeyType !== "ed25519") {
        throw new Error("JWK public key is not Ed25519");
      }
      return keyObj;
    }
    throw new Error("Unsupported public key object format");
  }

  if (typeof input !== "string") {
    throw new Error("Public key must be a string or JWK object");
  }

  const trimmed = input.trim();
  if (!trimmed) throw new Error("Public key is empty");

  // 1. PEM SPKI
  if (trimmed.includes("-----BEGIN PUBLIC KEY-----")) {
    const keyObj = createPublicKey({ key: trimmed, format: "pem", type: "spki" });
    if (keyObj.asymmetricKeyType !== "ed25519") {
      throw new Error(`Expected Ed25519 public key, got ${keyObj.asymmetricKeyType ?? "unknown"}`);
    }
    return keyObj;
  }

  // 2. JSON string (JWK)
  if (trimmed.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error("Public key JSON is malformed");
    }
    return parseSinglePublicKey(parsed);
  }

  // 3. Raw 32-byte hex (64 hex chars, optional 0x prefix)
  const hexCandidate = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (/^[0-9a-fA-F]{64}$/.test(hexCandidate)) {
    return rawEd25519ToKeyObject(Buffer.from(hexCandidate, "hex"));
  }

  // 4. Raw 32-byte strict base64url (43 chars, no padding)
  const b64url = base64urlDecode(trimmed);
  if (b64url && b64url.length === 32) {
    return rawEd25519ToKeyObject(b64url);
  }

  // 5. Raw 32-byte standard base64 (44 chars with padding)
  if (/^[A-Za-z0-9+/]{42,43}={1,2}$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.length === 32 && buf.toString("base64") === trimmed) {
      return rawEd25519ToKeyObject(buf);
    }
  }

  throw new Error("Unrecognized Ed25519 public key format (expected PEM, JWK, 64-char hex, or 32-byte base64url/base64)");
}

/**
 * Parse either a single Ed25519 public key OR a JSON keyring object
 * mapping key_id -> key (matching LUNARETH_SIGNING_PUBLIC_KEYS_JSON).
 * Returns { kind: "single", key } or { kind: "keyring", keys: Map<string, KeyObject> }.
 * @param {string | object} input
 */
// v5: statuses a signing-keys list entry may carry and still be usable for verification.
// "verify-only" is accepted as a synonym for retired. Revoked entries are always dropped.
const USABLE_LIST_STATUSES = Object.freeze(["active", "retired", "verify-only"]);

/**
 * True when a signing-keys list entry is marked revoked in any supported way:
 * status "revoked" (any case), revoked === true, or a non-null revoked_at / revoked_reason.
 */
function isRevokedEntry(entry) {
  if (typeof entry.status === "string" && entry.status.trim().toLowerCase() === "revoked") return true;
  if (entry.revoked === true || entry.revoked === "true") return true;
  if (entry.revoked_at !== null && entry.revoked_at !== undefined) return true;
  if (entry.revoked_reason !== null && entry.revoked_reason !== undefined) return true;
  return false;
}

/**
 * v5: load a list of signing-key objects, as returned by the public signing-keys endpoint
 * ({ keys: [ { kid, public_key_b64url, status, ... } ] }) or as a bare [ ... ] array.
 * Entries may use kid or key_id, and public_key_b64url or public_key. Active, retired and
 * verify-only entries are kept; revoked and unknown-status entries are dropped (fail closed).
 * The 100-key cap counts every listed entry, revoked ones included.
 */
function parseSigningKeysList(list, label) {
  if (list.length > MAX_OFFLINE_KEYS) {
    throw new Error(`${label} holds more than ${MAX_OFFLINE_KEYS} keys`);
  }
  const keys = new Map();
  for (const entry of list) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    if (isRevokedEntry(entry)) continue;
    if (entry.status !== undefined && entry.status !== null) {
      const st = typeof entry.status === "string" ? entry.status.trim().toLowerCase() : "";
      if (!USABLE_LIST_STATUSES.includes(st)) continue;
    }
    if (entry.alg !== undefined && entry.alg !== "Ed25519") continue;
    const kid = typeof entry.kid === "string" ? entry.kid : typeof entry.key_id === "string" ? entry.key_id : null;
    if (kid === null || !KEY_ID_PATTERN.test(kid) || keys.has(kid)) continue;
    const material = typeof entry.public_key_b64url === "string"
      ? entry.public_key_b64url
      : typeof entry.public_key === "string"
        ? entry.public_key
        : null;
    if (material === null) continue;
    try {
      keys.set(kid, parseSinglePublicKey(material));
    } catch {
      // Fail closed: skip invalid entries.
    }
  }
  if (keys.size === 0) {
    throw new Error(`${label} contains no valid active or retired Ed25519 keys`);
  }
  return { kind: "keyring", keys, source: "signing-keys" };
}

export function parsePublicKeyInput(input) {
  let obj = null;
  let arr = null;
  if (Array.isArray(input)) {
    arr = input;
  } else if (input && typeof input === "object") {
    obj = input;
  } else if (typeof input === "string" && (input.trim().startsWith("{") || input.trim().startsWith("["))) {
    let parsed;
    try {
      parsed = JSON.parse(input.trim());
    } catch {
      throw new Error("Public key JSON is malformed");
    }
    if (Array.isArray(parsed)) arr = parsed;
    else if (parsed && typeof parsed === "object") obj = parsed;
  }

  // v5: bare array of signing-key objects, [ { kid, public_key_b64url, status } ].
  if (arr) {
    return parseSigningKeysList(arr, "Signing-keys list");
  }

  // v4 (G-A1): downloadable keys snapshot { format: "crr-keys-snapshot-v1", keys: [{ kid, public_key_b64url, status }] }.
  // Only active and retired keys are loaded; revoked or unknown status entries are dropped (fail closed).
  if (obj && obj.format === KEYS_SNAPSHOT_FORMAT) {
    const keys = new Map();
    if (Array.isArray(obj.keys)) {
      for (const entry of obj.keys) {
        if (!entry || typeof entry !== "object") continue;
        if (entry.status !== "active" && entry.status !== "retired") continue;
        if (typeof entry.kid !== "string" || !KEY_ID_PATTERN.test(entry.kid) || keys.has(entry.kid)) continue;
        try {
          keys.set(entry.kid, parseSinglePublicKey(entry.public_key_b64url));
        } catch {
          // Fail closed: skip invalid snapshot entries.
        }
      }
    }
    if (keys.size === 0) {
      throw new Error("Keys snapshot contains no valid active or retired Ed25519 keys");
    }
    if (keys.size > MAX_OFFLINE_KEYS) {
      throw new Error(`Keys snapshot holds more than ${MAX_OFFLINE_KEYS} keys`);
    }
    return { kind: "keyring", keys, source: "snapshot" };
  }

  // v5: raw public signing-keys response { keys: [ ... ] } without a format field.
  if (obj && obj.format === undefined && Array.isArray(obj.keys) && !(obj.kty === "OKP" && obj.crv === "Ed25519")) {
    return parseSigningKeysList(obj.keys, "Signing-keys response");
  }
  if (obj && obj.format !== undefined && obj.format !== KEYS_SNAPSHOT_FORMAT && Array.isArray(obj.keys)) {
    throw new Error("Unsupported keys file format");
  }

  if (obj && !(obj.kty === "OKP" && obj.crv === "Ed25519")) {
    const keys = new Map();
    for (const [keyId, val] of Object.entries(obj)) {
      if (!KEY_ID_PATTERN.test(keyId)) continue;
      try {
        keys.set(keyId, parseSinglePublicKey(val));
      } catch {
        // Fail closed: skip invalid keyring entries.
      }
    }
    if (keys.size === 0) {
      throw new Error("Public keyring JSON contains no valid Ed25519 keys");
    }
    if (keys.size > MAX_OFFLINE_KEYS) {
      throw new Error(`Public keyring JSON holds more than ${MAX_OFFLINE_KEYS} keys`);
    }
    return { kind: "keyring", keys };
  }

  return { kind: "single", key: parseSinglePublicKey(input) };
}

/**
 * Decode an Ed25519 64-byte signature from base64url (canonical),
 * standard base64, or 128-char hex. Returns Buffer or null.
 * @param {unknown} sig
 * @returns {Buffer | null}
 */
export function parseSignature(sig) {
  if (typeof sig !== "string") return null;
  const trimmed = sig.trim();
  if (!trimmed) return null;

  // Canonical format from live backend signing.ts: strict base64url (86 chars, 64 bytes)
  const b64url = base64urlDecode(trimmed);
  if (b64url && b64url.length === 64) {
    return Buffer.from(b64url);
  }

  // Standard base64 (88 chars with ==)
  if (/^[A-Za-z0-9+/]{86}==$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.length === 64 && buf.toString("base64") === trimmed) return buf;
  }

  // Hex (128 hex chars, optional 0x)
  const hexCandidate = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (/^[0-9a-fA-F]{128}$/.test(hexCandidate)) {
    return Buffer.from(hexCandidate, "hex");
  }

  return null;
}

/**
 * Verify a single Cross Rail Receipts JSON record offline against an Ed25519 public key or keyring.
 * @param {Record<string, unknown>} receipt
 * @param {string | object} publicKeySource
 */
export function verifyReceiptOffline(receipt, publicKeySource) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return {
      ok: false,
      mode: "offline",
      code: "INVALID_RECEIPT",
      message: "Receipt must be a JSON object.",
    };
  }

  const keyId = typeof receipt.key_id === "string"
    ? receipt.key_id
    : typeof receipt.signing_key_id === "string"
      ? receipt.signing_key_id
      : null;

  if (receipt.signature_alg !== undefined && receipt.signature_alg !== SIGNATURE_ALG) {
    return {
      ok: false,
      mode: "offline",
      code: "UNSUPPORTED_ALGORITHM",
      public_id: typeof receipt.public_id === "string" ? receipt.public_id : null,
      message: `Unsupported signature_alg '${String(receipt.signature_alg)}' (expected '${SIGNATURE_ALG}').`,
    };
  }

  const validation = validateFields(receipt);
  if (!validation.ok) {
    return {
      ok: false,
      mode: "offline",
      code: "INVALID_SCHEMA",
      public_id: typeof receipt.public_id === "string" ? receipt.public_id : null,
      errors: validation.errors,
      message: "Canonical v1 field validation failed: " + validation.errors.map((e) => `${e.field}: ${e.reason}`).join("; "),
    };
  }

  const fields = validation.fields;
  if (!PUBLIC_ID_PATTERN.test(fields.public_id)) {
    return {
      ok: false,
      mode: "offline",
      code: "INVALID_PUBLIC_ID",
      public_id: fields.public_id,
      message: "public_id must match ^rct_[A-Za-z0-9_-]{1,64}$.",
    };
  }

  let canonical;
  try {
    canonical = buildCanonical(receipt);
  } catch (err) {
    if (err instanceof CanonicalError) {
      return {
        ok: false,
        mode: "offline",
        code: "INVALID_SCHEMA",
        public_id: fields.public_id,
        errors: err.errors,
        message: err.message,
      };
    }
    throw err;
  }

  const canonicalSha256 = sha256Hex(canonical);
  if (typeof receipt.signed_payload_hash === "string" && receipt.signed_payload_hash !== canonicalSha256) {
    return {
      ok: false,
      mode: "offline",
      code: "PAYLOAD_HASH_MISMATCH",
      public_id: fields.public_id,
      rail: fields.rail,
      amount_minor: fields.amount_minor,
      amount_display: formatAmountMinor(fields.amount_minor, fields.currency),
      currency: fields.currency,
      occurred_at: fields.occurred_at,
      agent: fields.agent_id,
      key_id: keyId,
      canonical_sha256: canonicalSha256,
      message: "signed_payload_hash does not match SHA-256 of canonical v1 payload.",
    };
  }

  const sigBytes = parseSignature(receipt.signature);
  if (!sigBytes) {
    return {
      ok: false,
      mode: "offline",
      code: "INVALID_SIGNATURE_FORMAT",
      public_id: fields.public_id,
      rail: fields.rail,
      amount_minor: fields.amount_minor,
      amount_display: formatAmountMinor(fields.amount_minor, fields.currency),
      currency: fields.currency,
      occurred_at: fields.occurred_at,
      agent: fields.agent_id,
      key_id: keyId,
      canonical_sha256: canonicalSha256,
      message: "Receipt signature is missing or not a valid 64-byte Ed25519 signature.",
    };
  }

  const parsedKey = parsePublicKeyInput(publicKeySource);
  let keyObj = null;
  let triedKeyId = null;
  if (parsedKey.kind === "single") {
    keyObj = parsedKey.key;
  } else {
    if (!keyId) {
      // v4 (G-A1): no key_id on the receipt (for example a JSON export row). Try every key in the
      // offline keyring or snapshot and accept only if exactly one key verifies the signature.
      const matched = [];
      for (const [id, candidate] of parsedKey.keys) {
        if (cryptoVerify(null, Buffer.from(canonical, "utf8"), candidate, sigBytes)) matched.push(id);
      }
      if (matched.length === 1) {
        keyObj = parsedKey.keys.get(matched[0]);
        triedKeyId = matched[0];
      } else {
        return {
          ok: false,
          mode: "offline",
          code: matched.length === 0 ? "INVALID_SIGNATURE" : "AMBIGUOUS_KEY",
          public_id: fields.public_id,
          rail: fields.rail,
          amount_minor: fields.amount_minor,
          amount_display: formatAmountMinor(fields.amount_minor, fields.currency),
          currency: fields.currency,
          occurred_at: fields.occurred_at,
          agent: fields.agent_id,
          key_id: null,
          canonical_sha256: canonicalSha256,
          message: matched.length === 0
            ? "Receipt has no key_id and no key in the supplied keyring or snapshot verifies its signature."
            : "Receipt has no key_id and more than one key verifies its signature.",
        };
      }
    } else if (!parsedKey.keys.has(keyId)) {
      return {
        ok: false,
        mode: "offline",
        code: "UNKNOWN_KEY_ID",
        public_id: fields.public_id,
        rail: fields.rail,
        amount_minor: fields.amount_minor,
        amount_display: formatAmountMinor(fields.amount_minor, fields.currency),
        currency: fields.currency,
        occurred_at: fields.occurred_at,
        agent: fields.agent_id,
        key_id: keyId,
        canonical_sha256: canonicalSha256,
        message: keyId ? `Key ID '${keyId}' was not found in the supplied keyring.` : "Receipt has no key_id/signing_key_id to match against the supplied keyring.",
      };
    }
    if (keyId) keyObj = parsedKey.keys.get(keyId);
  }

  const valid = cryptoVerify(null, Buffer.from(canonical, "utf8"), keyObj, sigBytes);
  const notes = [];
  if (Object.prototype.hasOwnProperty.call(RAIL_PRECISION_NOTES, fields.rail)) {
    notes.push(RAIL_PRECISION_NOTES[fields.rail]);
  }
  const decimals = Object.prototype.hasOwnProperty.call(CURRENCY_DECIMALS, fields.currency)
    ? CURRENCY_DECIMALS[fields.currency]
    : null;

  return {
    ok: Boolean(valid),
    mode: "offline",
    code: valid ? "VALID" : "INVALID_SIGNATURE",
    public_id: fields.public_id,
    rail: fields.rail,
    amount_minor: fields.amount_minor,
    amount_display: formatAmountMinor(fields.amount_minor, fields.currency),
    currency: fields.currency,
    decimals,
    occurred_at: fields.occurred_at,
    agent: fields.agent_id,
    task: fields.task_id || null,
    customer: fields.customer_ref || null,
    cost_center: fields.cost_center || null,
    invoice_line: fields.invoice_line || null,
    external_tx_id: fields.external_tx_id || null,
    key_id: keyId ?? triedKeyId,
    key_id_source: keyId ? "receipt" : triedKeyId ? "matched_by_trying_all_keys" : null,
    signature_alg: SIGNATURE_ALG,
    canonical_sha256: canonicalSha256,
    notes,
    message: valid
      ? "Ed25519 v1 signature is valid over canonical receipt payload."
      : "Ed25519 signature verification failed (payload tampered or wrong public key).",
  };
}

/**
 * Normalize and validate an online verify API base URL.
 * Requires https:// unless allowInsecureLocalhost is explicitly enabled for tests.
 */
export function normalizeApiBase(raw, options = {}) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("%%")) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const isLocal = parsed.hostname === "localhost";
  const allowHttp = Boolean(options.allowInsecureLocalhost) && isLocal;
  if (parsed.protocol !== "https:" && !(allowHttp && parsed.protocol === "http:")) return null;
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

/**
 * Verify a receipt online against the public no-key Cross Rail Receipts verify endpoint.
 * Never sends secrets or API keys.
 * @param {string | Record<string, unknown>} receiptOrId
 * @param {{ apiBase?: string, timeoutMs?: number, fetchImpl?: typeof fetch, allowInsecureLocalhost?: boolean }} [options]
 */
export async function verifyReceiptOnline(receiptOrId, options = {}) {
  const publicId = typeof receiptOrId === "string"
    ? receiptOrId.trim()
    : receiptOrId && typeof receiptOrId === "object" && typeof receiptOrId.public_id === "string"
      ? receiptOrId.public_id.trim()
      : "";

  if (!PUBLIC_ID_PATTERN.test(publicId)) {
    return {
      ok: false,
      mode: "online",
      code: "INVALID_PUBLIC_ID",
      public_id: publicId || null,
      network_error: false,
      message: "public_id must match ^rct_[A-Za-z0-9_-]{1,64}$.",
    };
  }

  const apiBase = normalizeApiBase(options.apiBase ?? DEFAULT_API_BASE, options);
  if (!apiBase) {
    return {
      ok: false,
      mode: "online",
      code: "INVALID_API_BASE",
      public_id: publicId,
      network_error: true,
      message: "API base URL must be a valid https:// URL without credentials, query, or fragment.",
    };
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
    ? Math.floor(options.timeoutMs)
    : DEFAULT_TIMEOUT_MS;

  const url = `${apiBase}/${encodeURIComponent(publicId)}`;
  let response;
  try {
    response = await fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const isTimeout = err && (err.name === "TimeoutError" || err.name === "AbortError");
    return {
      ok: false,
      mode: "online",
      code: isTimeout ? "TIMEOUT" : "NETWORK_ERROR",
      public_id: publicId,
      network_error: true,
      message: isTimeout
        ? `Online verification timed out after ${timeoutMs} ms.`
        : `Online verification request failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  const obj = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : null;

  if (response.status === 429) {
    return {
      ok: false,
      mode: "online",
      code: "RATE_LIMITED",
      http_status: 429,
      public_id: publicId,
      network_error: true,
      message: "Verification endpoint is temporarily rate-limited (HTTP 429).",
    };
  }

  if (response.status === 410 && obj && (obj.record_status === "withdrawn_by_issuer" || obj.record_status === "deleted_by_owner")) {
    return {
      ok: false,
      mode: "online",
      code: "WITHDRAWN",
      http_status: 410,
      public_id: publicId,
      deleted_at: typeof obj.deleted_at === "string" ? obj.deleted_at : null,
      network_error: false,
      message: "Receipt was withdrawn by its issuer (HTTP 410).",
    };
  }

  if (response.status === 404 && obj && obj.record_status === "not_available") {
    return {
      ok: false,
      mode: "online",
      code: "NOT_AVAILABLE",
      http_status: 404,
      public_id: publicId,
      network_error: false,
      message: "No record is available for this receipt ID (HTTP 404).",
    };
  }

  if (response.status === 200 && obj) {
    if (obj.signature_valid === false) {
      return {
        ok: false,
        mode: "online",
        code: "INVALID_SIGNATURE",
        http_status: 200,
        public_id: publicId,
        network_error: false,
        message: "Cross Rail Receipts could not verify a valid signature for this receipt.",
      };
    }
    if (obj.signature_valid === true && obj.signed_record && typeof obj.signed_record === "object") {
      const sr = obj.signed_record;
      const amountDisplay = formatAmountMinor(sr.amount_minor, sr.currency);
      return {
        ok: true,
        mode: "online",
        code: "VALID",
        http_status: 200,
        public_id: typeof sr.public_id === "string" ? sr.public_id : publicId,
        rail: typeof sr.rail === "string" ? sr.rail : null,
        amount_minor: sr.amount_minor !== undefined ? String(sr.amount_minor) : null,
        amount_display: amountDisplay,
        currency: typeof sr.currency === "string" ? sr.currency : null,
        occurred_at: typeof sr.occurred_at === "string" ? sr.occurred_at : null,
        occurred_at_is_z: typeof sr.occurred_at === "string" && ISO_Z_PATTERN.test(sr.occurred_at),
        agent: typeof sr.agent === "string" ? sr.agent : null,
        unsigned_status: obj.unsigned_status ?? null,
        network_error: false,
        message: "Online signature verification succeeded.",
      };
    }
  }

  return {
    ok: false,
    mode: "online",
    code: "UNEXPECTED_RESPONSE",
    http_status: response.status,
    public_id: publicId,
    network_error: true,
    message: `Unexpected response from verification endpoint (HTTP ${response.status}).`,
  };
}

/**
 * Verify a list of { source, receipt } items using a supplied async or sync verifier.
 */
export async function verifyBatch(items, verifier) {
  const results = [];
  let passed = 0;
  let failed = 0;
  for (const item of items) {
    const res = await verifier(item.receipt, item.source);
    const entry = { source: item.source, ...res };
    results.push(entry);
    if (entry.ok) passed += 1;
    else failed += 1;
  }
  return {
    ok: failed === 0 && results.length > 0,
    total: results.length,
    passed,
    failed,
    results,
  };
}
