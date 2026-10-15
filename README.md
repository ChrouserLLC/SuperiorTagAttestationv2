# Meta Quest Attestation — Backend

Server-side verification for Meta Quest Device & Application Integrity attestation.

The Unity client never decides whether attestation succeeded. It requests a
challenge, obtains a token from Meta, and posts the token here. This backend
verifies it with Meta and returns a minimal verdict.

## Layout

```
api/challenge.js   POST  -> issues a single-use, expiring nonce
api/verify.js      POST  -> verifies a token with Meta, returns a verdict
lib/policy.js      verdicts + configurable security policy
lib/metaVerify.js  Meta verification endpoint call + claim evaluation
lib/nonceStore.js  single-use nonce store (Vercel KV, in-memory fallback)
```

## Setup

1. Install Node 18+ and the Vercel CLI.
2. `cd attestation-backend`
3. `vercel link` — create/select a project.
4. Create a KV store (Redis) in the Vercel dashboard and link it to the
   project. This is **required in production**: without it nonces live in
   per-instance memory and single-use enforcement breaks across instances.
5. Copy `.env.example` to `.env.local` and fill in values (see below).
6. `vercel dev` to test locally, `vercel --prod` to deploy.

## Environment variables

| Variable | Purpose | Example |
|---|---|---|
| `META_APP_ID` | Numeric app ID from Meta dashboard | `1141595335965881` |
| `META_APP_SECRET` | App secret — **server only, never in the client** | `abc123...` |
| `EXPECTED_PACKAGE_ID` | Your Android package name | `com.musicflashback22.supergtag` |
| `EXPECTED_CERT_SHA256` | Accepted signing cert digest(s), comma-separated | `a1b2c3...` |
| `FAIL_MODE` | `closed` (prod) or `open` (dev only) | `closed` |
| `ALLOW_UNEVALUATED_DEVICE` | Accept `device_integrity_state == NotEvaluated` | `false` |
| `DEV_BYPASS` | Server-side dev bypass — **never true in prod** | `false` |
| `NONCE_TTL_SECONDS` | Nonce lifetime | `300` |
| `KV_REST_API_URL` | Vercel KV endpoint | auto-set by dashboard |
| `KV_REST_API_TOKEN` | Vercel KV token | auto-set by dashboard |

Never commit `.env.local`. Only `.env.example` (placeholders) belongs in git.

## Verdict values

| Verdict | Meaning |
|---|---|
| `VERIFIED` | Token and all required claims passed. Access granted. |
| `UNRECOGNIZED_APPLICATION` | Not a recognized store installation, or package/cert mismatch. |
| `UNTRUSTED_DEVICE` | Device integrity did not meet policy. |
| `INVALID_ATTESTATION` | Bad token, bad nonce, replay, expired, or malformed claims. |
| `UNAVAILABLE` | Meta or the network could not complete verification. |
| `UNSUPPORTED_ENVIRONMENT` | Device/build/SDK does not support attestation. |

`UNAVAILABLE` is **not** success. With `FAIL_MODE=closed` it denies access.

An unrecognized app is **not** evidence of cheating, and the backend issues no
bans. It only decides whether to grant access to the requested feature.

## Security notes

- The Meta app secret is used only server-side, is never returned to the
  client, and is never logged.
- Tokens are never logged. Only the verdict and reason are logged.
- Nonces are single-use: they are deleted on first claim, so replay fails.
- The client must use HTTPS; `UnityWebRequest` in the client refuses
  non-HTTPS URLs outright.
- Verification failures never cause automatic bans.
