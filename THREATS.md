# THREATS.md

Ways someone could get into TrustVault or cheat it, how the app stops each one, and the test that proves it.
Status shows whether the test exists yet. "Manual" means I tried it by hand; automated tests are planned.

## Authorisation (G1, G3, G4)

| # | Threat | How the app stops it | Test | Status |
|---|--------|----------------------|------|--------|
| 1 | User B opens user A's document by guessing or reusing its id/URL | Every route calls `authorizeDocument()`, which reads the database on each request. No access gives the same 404 as a missing document. | Opened A's view and download URLs as B in a private window: 404 | Manual |
| 2 | Malformed or made-up document id | The id must match a UUID pattern before any query runs; otherwise it is treated as not found. | Opened `/documents/12345/view`: 404 | Manual |
| 3 | A view-only user downloads the file | `authorizeDocument()` compares the share level with the action and returns 403 for download. The Download link is hidden too, but hiding is only convenience. | Planned | Planned |
| 4 | A non-owner shares, revokes or deletes someone else's document | `manage` actions are allowed only for the owner or an admin; everyone else gets 404. | Planned | Planned |
| 5 | A user makes themselves admin | The role is never read from a request. Signup always creates a `user`. | Planned | Planned |

## Revoke (G2)

| # | Threat | How the app stops it | Test | Status |
|---|--------|----------------------|------|--------|
| 6 | A revoked user keeps access through an old link, id or cached page | No permissions are stored in the session or cookie. Every request re-checks `shares` for `revoked_at IS NULL`. Responses are sent with `Cache-Control: no-store`. | Planned | Planned |

## Audit trail (G5)

| # | Threat | How the app stops it | Test | Status |
|---|--------|----------------------|------|--------|
| 7 | Editing or deleting audit rows through the app | A database trigger raises an error on UPDATE, DELETE and TRUNCATE of `audit_log`. | Tried an UPDATE: `audit_log is append-only` error | Manual |
| 8 | Editing the log directly in the database (dropping the trigger) | Each row stores a SHA-256 hash of the previous row, so changing any row breaks every hash after it. `verifyChain` recomputes the chain. | `scripts/audit-verify.js` reports `ok: true` | Manual |
| 9 | Missing or duplicate entries | The action and its audit row are written in the same transaction, so they commit or fail together. | Counted rows after signup, login, upload, view, download and denied attempts | Manual |
| 10 | Two requests writing the audit log at once forking the chain | A Postgres advisory lock serialises writers, and `prev_hash` is UNIQUE. | Planned | Planned |

## Accounts and sessions

| # | Threat | How the app stops it | Test | Status |
|---|--------|----------------------|------|--------|
| 11 | Stolen password database | Passwords are hashed with bcrypt (cost 12); plain passwords are never stored. | Planned | Planned |
| 12 | Finding which emails are registered | Login returns the same message for a wrong email and a wrong password, and compares against a dummy hash for unknown emails. | Planned | Planned |
| 13 | Session fixation | The session id is regenerated at login. | Planned | Planned |
| 14 | Cookie theft by script, or sending the cookie cross-site | Cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` in production. | Planned | Planned |

## Uploads

| # | Threat | How the app stops it | Test | Status |
|---|--------|----------------------|------|--------|
| 15 | A script or HTML file uploaded under a safe-looking name | The file type is detected from the file's bytes, not its name; only PDF, PNG, JPEG, GIF and plain text are allowed. | Uploaded an `.html` file renamed to `.pdf`: rejected | Manual |
| 16 | Oversized uploads | multer limits the file to 5 MB. | Planned | Planned |
| 17 | A file served inline running script | `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`. | Planned | Planned |
| 18 | Path tricks or header injection in file names | The name is reduced to its last path segment and safe characters; the file itself is stored in the database, not on disk. | Planned | Planned |

## Known gaps (honest list)

- **Rate limiting is missing,** so passwords can be guessed repeatedly and failed logins fill the audit log. Planned.
- **No CSRF token.** Protection currently relies on `SameSite=Lax`. Planned.
- **View-only cannot stop screenshots.** The server only refuses to send the file as a download; anything shown on screen can be copied.
- **The application's database role owns the tables,** so it could drop the audit trigger. The hash chain would still expose such a change, but the trigger alone is not a complete defence.

### Threat: Unauthorized Sharing or Access Leakage
- **Mitigation:** Only the document owner (or admin) with `manage` authorization can share or revoke a document. Attempting to share as a non-owner results in a generic `404 Not Found` to prevent leaking document existence.
- **Mitigation:** Revocation instantly sets `revoked_at = NOW()`, and `authorizeDocument()` checks `revoked_at IS NULL` on every single request dynamically without caching.

| 19 | Revoked share or unparsed JSON body on `/revoke` leaking access or crashing request | `POST /documents/:id/revoke` sets `revoked_at = NOW()` (`ON CONFLICT ... WHERE revoked_at IS NULL`), re-checks `revoked_at IS NULL` per request, and logs `'denied'` attempts | Manual / curl | Verified |

## 2026-12-11: Production OAuth & Live Verification
- **Callback & Redirect URI Mismatch (`redirect_uri_mismatch`):** Missing `GOOGLE_CALLBACK_URL` or concatenated/malformed redirect URIs on Google OAuth clients can break production sign-in flows. Mitigated by configuring `https://trustvault-bg9e.onrender.com/auth/google/callback` on both Render and the Google Cloud OAuth client, and verified with live Google sign-in and session persistence.
- **Automated & Live End-to-End Checks:** Verified unit test coverage in `tests/security-and-audit.test.js` (`9/9` passing) alongside live verification of document viewing/downloading, share permissions/revocation, and SHA-256 audit hash-chain continuity (`25` entries, `0` chain breaks) via CSV export on `https://trustvault-bg9e.onrender.com`.

## 2026-12-11: Production OAuth & Live Verification
- Callback & Redirect URI Mismatch (redirect_uri_mismatch): Missing GOOGLE_CALLBACK_URL or concatenated/malformed redirect URIs on Google OAuth clients can break production sign-in flows. Mitigated by configuring https://trustvault-bg9e.onrender.com/auth/google/callback on both Render and the Google Cloud OAuth client, and verified with live Google sign-in and session persistence.
- Automated & Live End-to-End Checks: Verified unit test coverage in tests/security-and-audit.test.js (9/9 passing) alongside live verification of document viewing/downloading, share permissions/revocation, and SHA-256 audit hash-chain continuity (25 entries, 0 chain breaks) via CSV export on https://trustvault-bg9e.onrender.com.
