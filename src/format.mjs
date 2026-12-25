// Human-readable and JSON formatters for crossrail-verify CLI output.
// Strips control and Unicode bidi override characters before display.

// v4 (G-B1): also strips U+061C ARABIC LETTER MARK. Used for text output and, since v4, for --json output.
const UNSAFE_DISPLAY_CHARS = /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

/**
 * Deep copy of a result with every string value and key stripped of control and bidi characters.
 * Display only: verification always runs on the original receipt bytes before formatting.
 */
export function sanitizeJsonValue(value) {
  if (typeof value === "string") return value.replace(UNSAFE_DISPLAY_CHARS, "");
  if (Array.isArray(value)) return value.map(sanitizeJsonValue);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k.replace(UNSAFE_DISPLAY_CHARS, "")] = sanitizeJsonValue(v);
    return out;
  }
  return value;
}

export function sanitizeText(value) {
  if (value === null || value === undefined) return "";
  return String(value).replace(UNSAFE_DISPLAY_CHARS, "").trim();
}

export function formatSingleResult(result, { json = false } = {}) {
  if (json) {
    return JSON.stringify(sanitizeJsonValue(result), null, 2);
  }
  const lines = [];
  const status = result.ok ? "PASS" : "FAIL";
  lines.push(`[${status}] ${sanitizeText(result.code)} (${sanitizeText(result.mode)})`);
  if (result.public_id) lines.push(`  Receipt ID : ${sanitizeText(result.public_id)}`);
  if (result.rail) lines.push(`  Rail       : ${sanitizeText(result.rail)}`);
  if (result.amount_display) lines.push(`  Amount     : ${sanitizeText(result.amount_display)}`);
  if (result.occurred_at) lines.push(`  Occurred   : ${sanitizeText(result.occurred_at)}`);
  if (result.agent) lines.push(`  Agent      : ${sanitizeText(result.agent)}`);
  if (result.key_id) lines.push(`  Key ID     : ${sanitizeText(result.key_id)}`);
  if (result.message) lines.push(`  Detail     : ${sanitizeText(result.message)}`);
  if (Array.isArray(result.notes)) {
    for (const note of result.notes) {
      lines.push(`  Note       : ${sanitizeText(note)}`);
    }
  }
  return lines.join("\n");
}

export function formatBatchResult(batch, { json = false } = {}) {
  if (json) {
    return JSON.stringify(sanitizeJsonValue(batch), null, 2);
  }
  const lines = [];
  for (const item of batch.results) {
    const status = item.ok ? "PASS" : "FAIL";
    const id = item.public_id ? sanitizeText(item.public_id) : "(unknown-id)";
    const rail = item.rail ? sanitizeText(item.rail) : "-";
    const amt = item.amount_display ? sanitizeText(item.amount_display) : "-";
    const src = item.source ? sanitizeText(item.source) : "";
    lines.push(`[${status}] ${id} | ${rail} | ${amt} | ${sanitizeText(item.code)} | ${src}`);
  }
  lines.push(`Summary: ${batch.passed}/${batch.total} passed, ${batch.failed} failed`);
  return lines.join("\n");
}
