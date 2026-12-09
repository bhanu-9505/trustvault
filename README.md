# TrustVault

Secure document storage and permissioned sharing with server-enforced access control, instant revocation, and an append-only hash-chained audit log.

## Key Features
- **Authentication & Sessions:** Password hashing with `bcrypt`, PostgreSQL-backed sessions (`connect-pg-simple`), and `httpOnly` / `SameSite=Lax` cookies.
- **Verified File Uploads:** Memory-buffered uploads up to 5 MB with signature / UTF-8 validation for PDF, PNG, JPEG, GIF, and plain text files.
- **Granular Permissions & Instant Revocation:** Dynamic ownership and active-share (`revoked_at IS NULL`) checks on `/view` and `/download`, plus UI and route revocation (`POST /documents/:id/revoke`).
- **Tamper-Evident Audit Log:** Append-only `audit_log` entries recorded inside database transactions and verified via `node scripts/audit-verify.js`.

## Environment Variables
```env
DATABASE_URL=postgres://...
SESSION_SECRET=replace-with-a-random-32-plus-character-secret
PORT=3000
NODE_ENV=production
```

## Run & Verify Locally
```bash
npm install
npm run dev
node scripts/audit-verify.js
```

## Links
- **GitHub:** https://github.com/bhanu-9505/trustvault
- **Live Demo:** _Add your deployed URL here_
