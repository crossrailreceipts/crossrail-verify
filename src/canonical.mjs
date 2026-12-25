// Canonical string v1 for Cross Rail Receipts.
// Exact parity with live backend _shared/canonical.js and site verify-core.js.
// Zero external dependencies; uses standard Web/Node APIs only.

import { createHash } from "node:crypto";

export const SIGNATURE_ALG = "Ed25519 v1";

export const RAILS = Object.freeze(["x402", "stripe", "coinbase"]);

export const CANONICAL_FIELDS = Object.freeze([
  "public_id",
  "rail",
  "agent_id",
  "task_id",
  "customer_ref",
  "cost_center",
  "invoice_line",
  "external_tx_id",
  "amount_minor",
  "currency",
  "occurred_at",
]);

export const PUBLIC_ID_PATTERN = /^rct_[A-Za-z0-9_-]{1,64}$/;
export const CURRENCY_PATTERN = /^[A-Z0-9]{2,10}$/;
export const KEY_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
export const ISO_Z_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const REQUIRED_TEXT = ["public_id", "agent_id"];
const OPTIONAL_TEXT = ["task_id", "customer_ref", "cost_center", "invoice_line", "external_tx_id"];
const AMOUNT_PATTERN = /^(0|[1-9][0-9]*)$/;
const TIMESTAMP_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

// Explicit currency decimal allowlist matching live verify-core.js.
// Unknown currencies display raw minor units so signed values are never misstated.
export const CURRENCY_DECIMALS = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CAD: 2,
  AUD: 2,
  CHF: 2,
  NZD: 2,
  SGD: 2,
  HKD: 2,
  MXN: 2,
  BRL: 2,
  INR: 2,
  SEK: 2,
  NOK: 2,
  DKK: 2,
  PLN: 2,
  ZAR: 2,
  BIF: 0,
  CLP: 0,
  DJF: 0,
  GNF: 0,
  ISK: 0,
  JPY: 0,
  KMF: 0,
  KRW: 0,
  MGA: 0,
  PYG: 0,
  RWF: 0,
  UGX: 0,
  VND: 0,
  VUV: 0,
  XAF: 0,
  XOF: 0,
  XPF: 0,
  BHD: 3,
  IQD: 3,
  JOD: 3,
  KWD: 3,
  LYD: 3,
  OMR: 3,
  TND: 3,
  CLF: 4,
  UYW: 4,
  USDC: 6,
  USDT: 6,
});

// Alias mapping from Cross Rail Receipts JSON/CSV export names to canonical v1 field names.
const EXPORT_ALIASES = Object.freeze([
  ["agent_id", "agent"],
  ["task_id", "task"],
  ["customer_ref", "customer"],
  ["external_tx_id", "tx_reference"],
]);

export class CanonicalError extends Error {
  /** @param {Array<{ field: string, reason: string }>} errors */
  constructor(errors) {
    super("canonical v1 validation failed: " + errors.map((e) => `${e.field}: ${e.reason}`).join("; "));
    this.name = "CanonicalError";
    this.errors = errors;
  }
}

export function textFieldError(value) {
  if (typeof value !== "string") return "must be a string";
  if (typeof value.isWellFormed === "function" && !value.isWellFormed()) return "must be well-formed Unicode";
  if (/[|\r\n]/.test(value)) return "must not contain '|', CR or LF";
  if (value.trim() !== value) return "must not have leading or trailing whitespace";
  return null;
}

export function normalizeAmountMinor(value) {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? String(value) : null;
  }
  if (typeof value === "string" && AMOUNT_PATTERN.test(value) && Number.isSafeInteger(Number(value))) {
    return value;
  }
  return null;
}

export function formatUtcSeconds(date) {
  return date.toISOString().slice(0, 19) + "Z";
}

export function normalizeOccurredAt(value) {
  if (typeof value !== "string") return null;
  const m = TIMESTAMP_PATTERN.exec(value);
  if (!m) return null;
  const [, ys, mos, ds, hs, mis, ss, frac, offset] = m;
  if (frac !== undefined && /[^0]/.test(frac)) return null;
  const [y, mo, d, h, mi, s] = [ys, mos, ds, hs, mis, ss].map(Number);
  if (y < 1000 || h > 23 || mi > 59 || s > 59) return null;
  const local = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  if (local.getUTCFullYear() !== y || local.getUTCMonth() !== mo - 1 || local.getUTCDate() !== d) return null;
  let offsetMinutes = 0;
  if (offset !== "Z") {
    const oh = Number(offset.slice(1, 3));
    const om = Number(offset.slice(4, 6));
    if (oh > 23 || om > 59) return null;
    offsetMinutes = (offset[0] === "+" ? 1 : -1) * (oh * 60 + om);
  }
  const utc = new Date(local.getTime() - offsetMinutes * 60_000);
  const year = utc.getUTCFullYear();
  if (year < 1970 || year > 9999) return null;
  return formatUtcSeconds(utc);
}

/**
 * Resolve canonical field names, accepting either internal canonical names
 * (agent_id, task_id, customer_ref, external_tx_id) or export aliases
 * (agent, task, customer, tx_reference). If both are provided with different
 * values, fail closed with a field error.
 */
export function normalizeReceiptInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new CanonicalError([{ field: "receipt", reason: "must be a JSON object" }]);
  }
  const merged = { ...input };
  const conflictErrors = [];
  for (const [canonicalKey, aliasKey] of EXPORT_ALIASES) {
    const hasCanonical = merged[canonicalKey] !== undefined && merged[canonicalKey] !== null;
    const hasAlias = merged[aliasKey] !== undefined && merged[aliasKey] !== null;
    if (hasCanonical && hasAlias && merged[canonicalKey] !== merged[aliasKey]) {
      conflictErrors.push({
        field: canonicalKey,
        reason: `conflicts with alias '${aliasKey}'`,
      });
    } else if (!hasCanonical && hasAlias) {
      merged[canonicalKey] = merged[aliasKey];
    }
  }
  if (conflictErrors.length) throw new CanonicalError(conflictErrors);
  return merged;
}

export function validateFields(input) {
  let normalized;
  try {
    normalized = normalizeReceiptInput(input);
  } catch (err) {
    if (err instanceof CanonicalError) return { ok: false, errors: err.errors };
    throw err;
  }

  const errors = [];
  const out = {};

  for (const field of REQUIRED_TEXT) {
    const reason = textFieldError(normalized[field]);
    if (reason) errors.push({ field, reason });
    else if (normalized[field] === "") errors.push({ field, reason: "is required" });
    else out[field] = normalized[field];
  }
  for (const field of OPTIONAL_TEXT) {
    const value = normalized[field] ?? "";
    const reason = textFieldError(value);
    if (reason) errors.push({ field, reason });
    else out[field] = value;
  }

  if (typeof normalized.rail === "string" && RAILS.includes(normalized.rail)) {
    out.rail = normalized.rail;
  } else {
    errors.push({ field: "rail", reason: `must be one of ${RAILS.join("|")}` });
  }

  if (typeof normalized.currency === "string" && CURRENCY_PATTERN.test(normalized.currency)) {
    out.currency = normalized.currency;
  } else {
    errors.push({ field: "currency", reason: "must match ^[A-Z0-9]{2,10}$" });
  }

  const amount = normalizeAmountMinor(normalized.amount_minor);
  if (amount === null) {
    errors.push({ field: "amount_minor", reason: "must be a non-negative safe integer in canonical base-10 form" });
  } else {
    out.amount_minor = amount;
  }

  const occurredAt = normalizeOccurredAt(normalized.occurred_at);
  if (occurredAt === null) {
    errors.push({ field: "occurred_at", reason: "must be an RFC 3339 timestamp with offset, whole seconds" });
  } else {
    out.occurred_at = occurredAt;
  }

  if (errors.length) return { ok: false, errors };
  return { ok: true, fields: out };
}

export function buildCanonical(input) {
  const result = validateFields(input);
  if (!result.ok) throw new CanonicalError(result.errors);
  return [SIGNATURE_ALG, ...CANONICAL_FIELDS.map((f) => result.fields[f])].join("|");
}

export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

export function base64urlEncode(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function base64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) return null;
  const buf = Buffer.from(str, "base64url");
  return buf.toString("base64url") === str ? new Uint8Array(buf) : null;
}

export function formatAmountMinor(amountMinor, currency) {
  const normalized = normalizeAmountMinor(amountMinor);
  if (normalized === null) return "Unavailable";
  const code = typeof currency === "string" ? currency.trim().toUpperCase() : "";
  const safeCode = /^[A-Z0-9_-]{2,12}$/.test(code) ? code : "";
  if (!Object.prototype.hasOwnProperty.call(CURRENCY_DECIMALS, safeCode)) {
    return safeCode ? `${normalized} (minor units) ${safeCode}` : `${normalized} (minor units)`;
  }
  const decimals = CURRENCY_DECIMALS[safeCode];
  if (decimals === 0) return `${normalized} ${safeCode}`;
  const digits = normalized.padStart(decimals + 1, "0");
  const whole = digits.slice(0, -decimals);
  const frac = digits.slice(-decimals);
  return `${whole}.${frac} ${safeCode}`;
}
