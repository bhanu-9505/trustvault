# TrustVault

A zero-trust document sharing and audit trail web application built with **Node.js**, **Express**, **PostgreSQL**, and **EJS**.

## Key Features
- **Server-Enforced Authorization (`src/authorize.js`):** Every document view, download, share, revoke, or delete checks ownership, admin status, or active `view` / `download` share permissions directly in PostgreSQL (`404` on missing/unauthorized/revoked access, `403` when attempting `download` with `view`-only access).
- **Tamper-Evident Audit Trail (`src/audit.js`):** Appends SHA-256 hash-chained audit records (`ts`, `actor_id`, `action`, `document_id`, `detail`, `prev_hash`, `hash`) inside database transactions, with category filters, search, human-readable summaries, and CSV export (`/audit/export.csv`).
- **Security & Audit Notices (`POST /security-notices`):** Persists subscriber email preferences in PostgreSQL (`security_notices`) with session authentication and toast feedback.
- **Automated Unit Tests (`tests/security-and-audit.test.js`):** Verifies authorization rules and SHA-256 hash-chain tamper detection with Jest.

## Prerequisites
- **Node.js** (v18+ recommended)
- **PostgreSQL** database running and reachable via `DATABASE_URL`

## Setup & Installation

1. **Clone the repository and install dependencies:**
   ```bash
   git clone [https://github.com/bhanu-9505/trustvault.git](https://github.com/bhanu-9505/trustvault.git)
   cd trustvault
   npm install
