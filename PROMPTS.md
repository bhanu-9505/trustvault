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
