# crossrail-verify

Open-source, zero-dependency Ed25519 receipt verifier CLI for **Cross Rail Receipts** (`crossrailreceipts.com`).

Verify signed payment receipts offline against a public key (or JSON keyring) or online against the public no-key verification endpoint across **x402**, **Coinbase Business**, and **Stripe**.

> **Version:** 0.2.0. Live on GitHub at https://github.com/crossrailreceipts/crossrail-verify. Not yet published to npm.
> **Non-custodial:** Read-only cryptographic record verification. Never holds, receives, or moves funds.

## Requirements

- Node.js 20.0.0 or newer (uses built-in `node:crypto` and ESM only; zero third-party runtime dependencies).

## Quickstart

### Offline cryptographic verification

```bash
# Verify a single x402 Base mainnet USDC receipt (6-decimal precision)
node bin/crossrail-verify.mjs examples/x402-base-usdc.json --pubkey examples/test-pubkey.pem

# Verify with machine-readable JSON output for CI or quarter-close scripts
node bin/crossrail-verify.mjs examples/x402-base-usdc.json --pubkey examples/test-pubkey.pem --json

# Verify a tampered receipt (exits with code 1)
node bin/crossrail-verify.mjs examples/tampered-amount.json --pubkey examples/test-pubkey.pem
```

`--pubkey` accepts a file path or inline value in any of these formats:
- PEM SPKI (`-----BEGIN PUBLIC KEY-----`)
- JWK (`{"kty":"OKP","crv":"Ed25519","x":"..."}`)
- Raw 32-byte Ed25519 public key in base64url (43 chars), standard base64 (44 chars), or hex (64 chars)
- JSON keyring (`{"<key_id>":"<base64url-or-pem>"}`), matched against the receipt's `key_id` or `signing_key_id`
- Keys snapshot (`--keys-file keys-snapshot.json`, format `crr-keys-snapshot-v1`) holding active and retired public keys
- v5: the saved JSON from the public signing-keys endpoint, either an object with a `keys` array of entries (`kid`, `public_key_b64url`, `status`) or a bare array of the same entries. Entries may use `kid` or `key_id`, and `public_key_b64url` or `public_key`. Revoked entries (`status: "revoked"`, `revoked: true`, or a non-null `revoked_at`) are ignored; active and retired (verify-only) entries are kept. At most 100 listed keys.

Save the public key list once, then verify offline as often as you like:

```bash
curl -s https://api.crossrailreceipts.com/functions/v1/signing-keys > keys.json
node bin/crossrail-verify.mjs receipt.json --keys-file keys.json
```

`examples/signing-keys-live.json` is the public signing-keys response saved on Thu Dec 24, 2026. It holds public keys only.
- v4: when a receipt has no `key_id` (for example a JSON export row), a keyring or snapshot is tried key by key, and the receipt is valid only if exactly one key verifies it

### Batch verification (directory or JSONL export)

```bash
# Verify every line in a JSONL export
node bin/crossrail-verify.mjs --batch examples/batch-sample.jsonl --pubkey examples/test-pubkey.pem

# Verify every .json file in a directory
node bin/crossrail-verify.mjs --batch ./exported-receipts/ --pubkey ./pubkey.pem --json
```

### Online verification (public no-key endpoint)

```bash
# Verify by receipt ID or receipt JSON file (sends zero API keys or secrets)
node bin/crossrail-verify.mjs rct_example_id --online
node bin/crossrail-verify.mjs ./receipt.json --online --api-base https://api.crossrailreceipts.com/functions/v1/receipts-verify
```

## Supported Rails & Precision

| Rail | Identifier | Currency / Precision | Notes |
| ---- | ---------- | -------------------- | ----- |
| x402 | `x402` | Base mainnet USDC, 6 decimals (`0.000001 USDC`) | Detached signed receipt verification; never modifies x402 wire payloads |
| Coinbase Business | `coinbase` | USDC, 6 decimals (`0.000001 USDC`); the live adapter default is USDC = 6 and refuses USD with 422 | Matches Coinbase Business webhook/export records |
| Stripe | `stripe` | USD and ISO currencies per explicit decimal allowlist | Integer minor units formatted without floating-point math |

## Canonical v1 Payload Format

Signatures (`Ed25519 v1`) are computed over the UTF-8 bytes of the pipe-delimited canonical string:

```text
Ed25519 v1|<public_id>|<rail>|<agent_id>|<task_id>|<customer_ref>|<cost_center>|<invoice_line>|<external_tx_id>|<amount_minor>|<currency>|<occurred_at>
```

Both internal canonical field names (`agent_id`, `task_id`, `customer_ref`, `external_tx_id`) and JSON export aliases (`agent`, `task`, `customer`, `tx_reference`) are accepted. If both appear with different values, verification fails closed.

## Exit Codes

- `0`: Valid signature (or all receipts valid in `--batch` mode).
- `1`: Invalid signature, tampered payload, schema mismatch, or withdrawn/unavailable record.
- `2`: Usage error, unreadable file, malformed JSON in a receipt file or in a `--batch` `.json`/`.jsonl` input, invalid public key, or network/timeout error.

## Running Tests

```bash
npm test
npm run check
```

## What a valid signature means

A PASS or VALID result means the receipt's signature matches a key in the public keyring you checked against, and the signed fields have not changed since signing. In plain words: Cross Rail Receipts recorded a payment event for the rail, amount, and time shown, as reported by the source. A receipt is only as accurate as that source. It does not prove that a payment is final, settled, not refunded or reversed, or lawful. It is not tax, legal, or accounting advice.

crossrail-verify is read-only. It never holds, receives, or moves funds.

## License

MIT - see `LICENSE`.
