#!/usr/bin/env node
// Cross Rail Receipts open-source receipt verifier CLI (MIT).
// Exit codes: 0 = valid, 1 = invalid signature/schema/missing, 2 = usage/IO/network error.

import { readFile, readdir, stat } from "node:fs/promises";
import { resolve, join } from "node:path";
import {
  DEFAULT_API_BASE,
  DEFAULT_TIMEOUT_MS,
  parsePublicKeyInput,
  verifyBatch,
  verifyReceiptOffline,
  verifyReceiptOnline,
} from "../src/verify.mjs";
import { formatBatchResult, formatSingleResult } from "../src/format.mjs";

const VERSION = "0.2.0";

const HELP_TEXT = `crossrail-verify v${VERSION} - Cross Rail Receipts Ed25519 receipt verifier (MIT)

Usage:
  crossrail-verify <receipt.json> --pubkey <pubkey.pem|jwk|hex|b64url|keyring.json|keys-snapshot.json> [--json]
  crossrail-verify <receipt.json> --keys-file <keyring.json|keys-snapshot.json|signing-keys.json> [--json]
  crossrail-verify <receipt.json|rct_id> --online [--api-base <url>] [--timeout <ms>] [--json]
  crossrail-verify --batch <dir-or-jsonl> --pubkey <pubkey|keyring.json|keys-snapshot.json> [--json]
  crossrail-verify --batch <dir-or-jsonl> --online [--api-base <url>] [--json]

Options:
  --pubkey <path-or-value>   Ed25519 public key (PEM, JWK, 64-char hex, 32-byte base64url/base64,
                             JSON keyring {"<key_id>":"<key>"}, keys snapshot
                             {"format":"crr-keys-snapshot-v1","keys":[...]}, or the saved JSON from the
                             public signing-keys endpoint, {"keys":[...]} or a bare [...]) for offline
                             verification.
  --keys-file <path>         Same as --pubkey, for a JSON keyring, keys snapshot, or saved signing-keys
                             response holding active and retired public keys (revoked entries ignored). When a receipt has no key_id (JSON export rows),
                             every key is tried and the receipt is valid only if exactly one matches.
  --online                   Verify against the public no-key Cross Rail Receipts endpoint.
  --api-base <url>           Override online verify base URL (default: ${DEFAULT_API_BASE}).
  --timeout <ms>             Online request timeout in milliseconds (default: ${DEFAULT_TIMEOUT_MS}).
  --batch <path>             Verify all .json files in a directory or all lines in a .jsonl file.
  --json                     Emit machine-readable JSON output.
  -v, --version              Print version and exit.
  -h, --help                 Print this help text and exit.

Exit codes:
  0  Valid receipt(s)
  1  Invalid signature, tampered payload, schema mismatch, or withdrawn/unavailable record
  2  Usage error, unreadable file, malformed JSON in a receipt file or batch input, bad public key, or network/timeout error

Note: VALID means the signature matches the recorded fields. It does not prove payment settlement, finality, or that the payment was not reversed.
`;

function parseArgs(argv) {
  const opts = {
    target: null,
    pubkey: null,
    online: false,
    apiBase: DEFAULT_API_BASE,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    batch: null,
    json: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else if (arg === "--online") {
      opts.online = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--pubkey" || arg === "--keys-file") {
      if (i + 1 >= argv.length) throw new Error(`${arg} requires a value`);
      if (opts.pubkey) throw new Error("specify --pubkey or --keys-file once, not both");
      opts.pubkey = argv[++i];
    } else if (arg === "--api-base") {
      if (i + 1 >= argv.length) throw new Error("--api-base requires a URL");
      opts.apiBase = argv[++i];
    } else if (arg === "--timeout") {
      if (i + 1 >= argv.length) throw new Error("--timeout requires milliseconds");
      const n = Number(argv[++i]);
      if (!Number.isFinite(n) || n <= 0) throw new Error("--timeout must be a positive number");
      opts.timeoutMs = Math.floor(n);
    } else if (arg === "--batch") {
      if (i + 1 >= argv.length) throw new Error("--batch requires a directory or .jsonl path");
      opts.batch = argv[++i];
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else if (!opts.target) {
      opts.target = arg;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }
  return opts;
}

async function loadPublicKeySource(spec) {
  // If spec points to an existing readable file, read its contents; otherwise treat as inline key material.
  try {
    const st = await stat(spec);
    if (st.isFile()) {
      return await readFile(spec, "utf8");
    }
  } catch {
    // Not a file on disk; treat as inline PEM/JWK/hex/base64url literal.
  }
  return spec;
}

async function loadBatchItems(batchPath) {
  const abs = resolve(batchPath);
  const st = await stat(abs);
  const items = [];

  if (st.isDirectory()) {
    const names = (await readdir(abs)).filter((n) => n.endsWith(".json")).sort();
    for (const name of names) {
      const full = join(abs, name);
      const raw = await readFile(full, "utf8");
      try {
        items.push({ source: name, receipt: JSON.parse(raw) });
      } catch (err) {
        throw new Error(`Malformed JSON in ${name}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return items;
  }

  if (st.isFile()) {
    const raw = await readFile(abs, "utf8");
    const lines = raw.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx].trim();
      if (!line) continue;
      try {
        items.push({ source: `${batchPath}:${idx + 1}`, receipt: JSON.parse(line) });
      } catch (err) {
        throw new Error(`Malformed JSON at ${batchPath}:${idx + 1}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return items;
  }

  throw new Error(`--batch path is neither a file nor a directory: ${batchPath}`);
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\nRun with --help for usage.\n`);
    process.exit(2);
  }

  if (opts.help) {
    process.stdout.write(HELP_TEXT);
    process.exit(0);
  }

  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }

  if (opts.online && opts.pubkey) {
    process.stderr.write("Error: specify either --pubkey (offline) or --online, not both.\n");
    process.exit(2);
  }

  if (!opts.online && !opts.pubkey) {
    process.stderr.write("Error: specify --pubkey <key> or --keys-file <keyset> for offline verification or --online for online verification.\n");
    process.exit(2);
  }

  if (!opts.batch && !opts.target) {
    process.stderr.write("Error: provide a receipt file/ID or --batch <dir-or-jsonl>.\n");
    process.exit(2);
  }

  let pubkeySource = null;
  if (opts.pubkey) {
    try {
      pubkeySource = await loadPublicKeySource(opts.pubkey);
      parsePublicKeyInput(pubkeySource);
    } catch (err) {
      process.stderr.write(`Error loading public key: ${err.message}\n`);
      process.exit(2);
    }
  }

  try {
    if (opts.batch) {
      const items = await loadBatchItems(opts.batch);
      if (items.length === 0) {
        process.stderr.write("Error: batch source contained 0 receipts.\n");
        process.exit(2);
      }
      const batchResult = await verifyBatch(items, async (receipt) => {
        if (opts.online) {
          return await verifyReceiptOnline(receipt, {
            apiBase: opts.apiBase,
            timeoutMs: opts.timeoutMs,
          });
        }
        return verifyReceiptOffline(receipt, pubkeySource);
      });
      process.stdout.write(formatBatchResult(batchResult, { json: opts.json }) + "\n");
      const hasNetworkErr = batchResult.results.some((r) => r.network_error === true);
      process.exit(batchResult.ok ? 0 : hasNetworkErr ? 2 : 1);
    }

    // Single receipt verification
    if (opts.online) {
      let input = opts.target;
      if (!/^rct_[A-Za-z0-9_-]{1,64}$/.test(opts.target)) {
        const raw = await readFile(resolve(opts.target), "utf8");
        input = JSON.parse(raw);
      }
      const result = await verifyReceiptOnline(input, {
        apiBase: opts.apiBase,
        timeoutMs: opts.timeoutMs,
      });
      process.stdout.write(formatSingleResult(result, { json: opts.json }) + "\n");
      process.exit(result.ok ? 0 : result.network_error ? 2 : 1);
    }

    const raw = await readFile(resolve(opts.target), "utf8");
    const receipt = JSON.parse(raw);
    const result = verifyReceiptOffline(receipt, pubkeySource);
    process.stdout.write(formatSingleResult(result, { json: opts.json }) + "\n");
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }
}

main();
