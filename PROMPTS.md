# PROMPTS.md

A running log of where the AI was wrong or generic, and what I did about it.

## 2026-12-04: Stack and auth choice
- **What I asked:** Which stack to use and how to build login for TrustVault.
- **What the AI first suggested:** FastAPI/Python and, in general, JWT-style tokens.
- **Problem:** My strongest background is Node/Express (my FITNOVA project). Also, stateless JWTs stay valid until they expire, which conflicts with G2 (revoke must work immediately).
- **What I did:** Chose Node + Express + PostgreSQL with server-side sessions, and decided every document request will re-check permissions in the database.

## 2026-12-05: TLS certificate checking in the database connection
- **What the AI gave me:** a `db.js` with `ssl: { rejectUnauthorized: false }`.
- **Problem:** that setting turns off certificate verification, so the app would talk to any server that claims to be the database. The `pg` library also printed a warning about `sslmode=require`.
- **What I did:** removed the option and set `sslmode=verify-full` in `DATABASE_URL`, so the server certificate is checked. Re-ran the connection test to confirm it still connects.

## 2026-12-06: Testing the document access rules
- **What I tested:** uploaded a JPEG as user A, then opened its view and download URLs as user B in an incognito window, and also tried a made-up id.
- **Result:** all three returned "Not found" and each wrote one `denied` audit row. A `.html` file renamed to `.pdf` was rejected because the server checks the file's real bytes, not its name.
- **What I learned:** a 404 (not 403) for other people's documents means a user cannot even tell whether a document id exists.

## Day 4 - December 7, 2026
- Implemented secure document sharing (`POST /documents/:id/share`) with role/permission validation (`view` or `download`).
- Implemented instant access revocation (`POST /documents/:id/revoke`) setting `revoked_at = NOW()`.
- Integrated sharing forms and "Shared with me" section into `src/views/documents.ejs`.

## 2026-12-08: Share upsert partial index, revoke verification, and audit chain check
- **What I asked:** How to resolve the Postgres `ON CONFLICT` error on active shares, verify immediate access revocation, and confirm audit log hash-chain integrity.
- **What the AI first suggested:** A plain `ON CONFLICT (document_id, grantee_id)` clause and JSON-bodied revoke `curl` calls using a placeholder session cookie.
- **Problem:** `shares` uses partial unique index `shares_active_key` (`WHERE revoked_at IS NULL`), so an unqualified `ON CONFLICT` causes Postgres error `42P10`; also, sending `Content-Type: application/json` to `/revoke` threw `TypeError: Cannot destructure property 'granteeId' of 'req.body' as it is undefined` when only form-urlencoded parsing was active, and a stale/placeholder cookie redirected to `/login`.
- **What I did:** Updated `src/routes/documents.js` to use `ON CONFLICT (document_id, grantee_id) WHERE revoked_at IS NULL` (`d6b25e7`), tested sharing and `view`/`download` in an Incognito window (`test.reviewer@example.com`), authenticated via `POST /login` to send form-encoded `POST /documents/:id/revoke`, verified revoked access returns `Not found.` (`'denied'` in `audit_log`), and ran `node scripts/audit-verify.js` (`ok: true`, `75` entries).
