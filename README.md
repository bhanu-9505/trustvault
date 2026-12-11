# TrustVault

A zero-trust document sharing and tamper-evident audit trail web application built with **Node.js**, **Express**, **PostgreSQL**, and **EJS**.

## Live Deployment
- **Live App:** https://trustvault-bg9e.onrender.com
- **Google OAuth Callback:** `https://trustvault-bg9e.onrender.com/auth/google/callback`

## Why TrustVault (Zero-Trust & Security Highlights)
- **Server-Enforced Authorization (`src/authorize.js`):** Checks document ownership, admin status, or active `view` / `download` share permissions in PostgreSQL on every request rather than trusting client state or cached sessions. Returns `404` for missing, unauthorized, revoked, or malformed/non-UUID document IDs (avoiding existence leaks) and `403` when a `view`-only user attempts `download`.
- **Granular Sharing & Instant Revocation:** Supports sharing documents with `view` or `download` permissions and revoking access (`POST /documents/:id/revoke`) by setting `revoked_at = NOW()` (`WHERE revoked_at IS NULL`), with `Cache-Control: no-store` so revoked access stops immediately.
- **Byte-Sniffed Uploads & Hardened Headers:** Validates uploaded file types by file bytes (PDF, PNG, JPEG, GIF, and plain text) with a 5 MB upload limit, safe filename handling, and security headers (`Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`).
- **Tamper-Evident SHA-256 Audit Trail (`src/audit.js`):** Appends SHA-256 hash-chained audit entries inside database transactions with a PostgreSQL append-only trigger and advisory lock serialization, plus filtering, search, chain verification (`scripts/audit-verify.js`), and CSV export (`/audit/export.csv`).
- **Authentication & Security Notices:** Supports session-based auth and Google OAuth sign-in, alongside `POST /security-notices` to store subscriber emails in PostgreSQL (`security_notices`) with user feedback.

## Project Structure
- `src/` — Express app, routes, authorization (`src/authorize.js`), audit logging (`src/audit.js`), and EJS views
- `migrations/` — PostgreSQL schema migrations, share indexes, and append-only audit triggers
- `scripts/` — Utility and verification scripts (including `scripts/audit-verify.js`)
- `tests/` — Automated Jest security and audit tests (`tests/security-and-audit.test.js`)
- `THREATS.md` — Threat model, mitigations, test status, and verification log
- `PROMPTS.md` — Development and debugging log of AI suggestions, issues caught, and fixes applied

## Setup & Local Development
1. **Install dependencies:**
   ```bash
   npm install
