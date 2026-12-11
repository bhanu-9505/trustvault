# TrustVault

A zero-trust document sharing and tamper-evident audit trail web application built with **Node.js**, **Express**, **PostgreSQL**, and **EJS**.

## Live Deployment
- **Live App:** https://trustvault-bg9e.onrender.com
- **Google OAuth Callback:** `https://trustvault-bg9e.onrender.com/auth/google/callback`

## Security & Architecture Highlights
- **Server-Enforced Authorization (`src/authorize.js`):** Checks document ownership, admin status, or active `view` / `download` share permissions in PostgreSQL on every request. Returns `404` for missing, unauthorized, revoked, or malformed/non-UUID document IDs (avoiding existence leaks) and `403` when a `view`-only user attempts `download`.
- **Granular Sharing & Instant Revocation:** Supports sharing at `view` or `download` levels and revoking access (`POST /documents/:id/revoke`) by setting `revoked_at = NOW()` (`WHERE revoked_at IS NULL`), with `Cache-Control: private, no-store` so revoked access stops immediately.
- **Hardened Uploads & Response Headers:** Validates uploaded file bytes (PDF, PNG, JPEG, GIF, and plain text) with a 5 MB size limit, sanitized filenames, and security headers (`Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`).
- **Tamper-Evident SHA-256 Audit Trail (`src/audit.js`):** Appends SHA-256 hash-chained log entries inside database transactions with a PostgreSQL append-only trigger and advisory lock serialization, plus filtering, search, chain verification (`scripts/audit-verify.js`), and CSV export (`/audit/export.csv`).
- **Authentication & Security Notices:** Supports session-based auth and Google OAuth sign-in, plus `POST /security-notices` to store subscriber emails in PostgreSQL (`security_notices`).

## Project Structure
- `src/` — Express app, routes, authorization (`src/authorize.js`), audit logging (`src/audit.js`), and EJS views
- `migrations/` — PostgreSQL schema migrations, share indexes, and append-only audit triggers
- `scripts/` — Verification scripts (including `scripts/audit-verify.js`)
- `tests/` — Automated Jest security and audit tests (`tests/security-and-audit.test.js`)
- `THREATS.md` — Threat model, mitigations, test statuses, and verification notes
- `PROMPTS.md` — Development log of AI suggestions, mistakes/limitations caught, and fixes applied

## Setup & Verification
1. Install dependencies: `npm install`
2. Configure `.env` with `DATABASE_URL` (for example with `sslmode=verify-full`), a strong `SESSION_SECRET` (32+ characters), `PORT=3000`, and Google OAuth variables (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_CALLBACK_URL`) if using Google sign-in.
3. Run migrations: `npm run migrate up`
4. Run automated tests and audit chain verification: `npm test` and `node scripts/audit-verify.js`
5. Start the server: `npm run dev` (or `npm start` for production).
