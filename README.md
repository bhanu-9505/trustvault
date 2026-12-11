# TrustVault

A zero-trust document sharing and audit trail web application built with **Node.js**, **Express**, **PostgreSQL**, and **EJS**.

## Live Deployment
- **Live App:** https://trustvault-bg9e.onrender.com

## Key Features
- **Server-Enforced Authorization (`src/authorize.js`):** Verifies ownership, admin status, or active `view` / `download` share permissions directly in PostgreSQL (`404` for unauthorized/revoked/missing access, `403` when attempting `download` with `view`-only access).
- **Tamper-Evident Audit Trail (`src/audit.js`):** Appends SHA-256 hash-chained log entries inside transactions with category filters, search, human-readable summaries, and CSV export (`/audit/export.csv`).
- **Security & Audit Notices (`POST /security-notices`):** Stores subscriber emails in PostgreSQL (`security_notices`) with session auth and toast feedback.
- **Automated Unit Tests (`tests/security-and-audit.test.js`):** Tests authorization rules and SHA-256 hash-chain tamper detection with Jest.

## Setup & Run
1. Install dependencies: `npm install`
2. Configure `.env` with `DATABASE_URL`, `SESSION_SECRET` (32+ chars), and `PORT=3000`
3. Run migrations: `npm run migrate`
4. Run tests: `npm test`
5. Start server: `npm run dev` (or `npm start`)
