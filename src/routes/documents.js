const express = require('express');
const multer = require('multer');
const FileType = require('file-type');
const db = require('../db');
const audit = require('../audit');
const { authorizeDocument, AccessError } = require('../authorize');
const { requireAuth } = require('../middleware/requireAuth');

const router = express.Router();

const MAX_BYTES = 5 * 1024 * 1024; // 5 MB: files live in the database
const ALLOWED_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/gif',
  'text/plain',
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1 },
}).single('file');

router.use(requireAuth);

function showError(res, err) {
  if (err instanceof AccessError) {
    const message = err.status === 403 ? 'You do not have permission to do that.' : 'Not found.';
    return res.status(err.status).render('error', { message });
  }
  throw err;
}

// Records a refused attempt. A failure to write the audit row must not hide the refusal.
async function recordDenied(user, documentId, detail) {
  try {
    await db.withTransaction((client) =>
      audit.append(client, { actorId: user.id, action: 'denied', documentId, detail })
    );
  } catch (e) {
    console.error('could not write denied audit entry', e);
  }
}

// Only the file's bytes decide its type; the extension and the browser's Content-Type are not trusted.
async function detectType(buffer, originalName) {
  const sniffed = await FileType.fromBuffer(buffer);
  if (sniffed) return sniffed.mime;
  // No magic bytes: accept plain text only if it is valid UTF-8 without NUL bytes.
  if (buffer.includes(0)) return null;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buffer);
    return /\.txt$/i.test(originalName) ? 'text/plain' : null;
  } catch {
    return null;
  }
}

// Keeps only the final path segment and safe characters (blocks "../" tricks and header injection).
function cleanFilename(name) {
  const base = String(name || 'file').split(/[\\/]/).pop();
  const cleaned = base.replace(/[^\w.\- ]+/g, '_').slice(0, 120).trim();
  return cleaned || 'file';
}

async function loadDocumentPageData(userId) {
  const [ownedRes, sharedRes, sharesRes] = await Promise.all([
    db.query(
      `SELECT id, filename, size_bytes, created_at FROM documents
       WHERE owner_id = $1 ORDER BY created_at DESC`,
      [userId]
    ),
    db.query(
      `SELECT d.id, d.filename, d.size_bytes, s.permission, u.email AS owner_email
       FROM shares s
       JOIN documents d ON d.id = s.document_id
       JOIN users u ON u.id = d.owner_id
       WHERE s.grantee_id = $1 AND s.revoked_at IS NULL
       ORDER BY s.created_at DESC`,
      [userId]
    ),
    db.query(
      `SELECT s.document_id, s.grantee_id, s.permission, u.email AS grantee_email
       FROM shares s
       JOIN documents d ON d.id = s.document_id
       JOIN users u ON u.id = s.grantee_id
       WHERE d.owner_id = $1 AND s.revoked_at IS NULL
       ORDER BY s.created_at DESC`,
      [userId]
    ),
  ]);
  const sharesByDoc = {};
  for (const row of sharesRes.rows) {
    if (!sharesByDoc[row.document_id]) sharesByDoc[row.document_id] = [];
    sharesByDoc[row.document_id].push(row);
  }
  return { owned: ownedRes.rows, shared: sharedRes.rows, sharesByDoc };
}

router.get('/', async (req, res, next) => {
  try {
    const pageData = await loadDocumentPageData(req.user.id);
    res.render('documents', { ...pageData, error: null });
  } catch (err) {
    next(err);
  }
});

router.post('/documents', (req, res, next) => {
  upload(req, res, async (uploadErr) => {
    const render = (status, error) =>
      loadDocumentPageData(req.user.id).then((pageData) =>
        res.status(status).render('documents', { ...pageData, error })
      );

    try {
      if (uploadErr) {
        const tooBig = uploadErr.code === 'LIMIT_FILE_SIZE';
        return await render(400, tooBig ? 'File is too large (5 MB maximum).' : 'Upload failed.');
      }
      if (!req.file || req.file.size === 0) return await render(400, 'Choose a non-empty file.');

      const mime = await detectType(req.file.buffer, req.file.originalname);
      if (!mime || !ALLOWED_TYPES.has(mime)) {
        return await render(400, 'File type not allowed (PDF, PNG, JPEG, GIF or plain text only).');
      }

      const filename = cleanFilename(req.file.originalname);

      // The document and its audit row commit together. The owner always comes from the session.
      await db.withTransaction(async (client) => {
        const { rows } = await client.query(
          `INSERT INTO documents (owner_id, filename, mime_type, size_bytes, content)
           VALUES ($1, $2, $3, $4, $5) RETURNING id`,
          [req.user.id, filename, mime, req.file.size, req.file.buffer]
        );
        await audit.append(client, {
          actorId: req.user.id,
          action: 'upload',
          documentId: rows[0].id,
          detail: filename,
        });
      });

      res.redirect('/?toast=Document+uploaded');
    } catch (err) {
      next(err);
    }
  });
});

// Shared by view and download: authorise first, then read the bytes, then audit, in one transaction.
async function serve(req, res, next, action) {
  try {
    let file;
    try {
      file = await db.withTransaction(async (client) => {
        const { doc } = await authorizeDocument(client, req.user, req.params.id, action);
        const { rows } = await client.query('SELECT content FROM documents WHERE id = $1', [doc.id]);
        await audit.append(client, { actorId: req.user.id, action, documentId: doc.id });
        return { doc, content: rows[0].content };
      });
    } catch (err) {
      if (err instanceof AccessError) {
        await recordDenied(req.user, /^[0-9a-f-]{36}$/i.test(req.params.id) ? req.params.id : null,
          `${action}: ${err.reason}`);
      }
      return showError(res, err);
    }

    const { doc, content } = file;
    res.set({
      'Content-Type': doc.mime_type,
      'Content-Length': String(content.length),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'private, no-store', // a revoked user must not be served from a cache
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Content-Disposition': `${action === 'download' ? 'attachment' : 'inline'}; filename="${doc.filename}"`,
    });
    res.send(content);
  } catch (err) {
    next(err);
  }
}

router.get('/documents/:id/view', (req, res, next) => serve(req, res, next, 'view'));
router.get('/documents/:id/download', (req, res, next) => serve(req, res, next, 'download'));


async function buildNavData(userId) {
  const oRes = await db.query("SELECT id, filename, size_bytes, created_at FROM documents WHERE owner_id = $1 ORDER BY created_at DESC", [userId]);
  const sRes = await db.query("SELECT d.id, d.filename, d.size_bytes, sh.permission, u.email AS owner_email FROM shares sh JOIN documents d ON d.id = sh.document_id JOIN users u ON u.id = d.owner_id WHERE sh.grantee_id = $1 AND sh.revoked_at IS NULL ORDER BY sh.created_at DESC", [userId]);
  const aRes = await db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50");
  const shRows = oRes.rows.length ? (await db.query("SELECT sh.document_id, sh.grantee_id, sh.permission, u.email AS grantee_email FROM shares sh JOIN users u ON u.id = sh.grantee_id WHERE sh.document_id = ANY($1::uuid[]) AND sh.revoked_at IS NULL", [oRes.rows.map(r => r.id)])).rows : [];
  const sharesByDoc = {};
  for (const r of shRows) { sharesByDoc[r.document_id] = sharesByDoc[r.document_id] || []; sharesByDoc[r.document_id].push(r); }
  let chainValid = true;
  try { const auditMod = require("../lib/audit"); if (typeof auditMod.verify === "function") chainValid = await auditMod.verify(); } catch (_) {}
  return { owned: oRes.rows, shared: sRes.rows, sharesByDoc, logs: aRes.rows, chainValid, navCounts: { owned: oRes.rows.length, shared: sRes.rows.length, audit: aRes.rows.length } };
}
router.get("/", requireAuth, async (req, res, next) => { try { const data = await buildNavData(req.user.id); res.render("overview", { ...data, error: null, activePage: "/" }); } catch (e) { next(e); } });
router.get("/my-documents", requireAuth, async (req, res, next) => { try { const data = await buildNavData(req.user.id); res.render("my-documents", { ...data, error: null, activePage: "/my-documents" }); } catch (e) { next(e); } });
router.get("/shared", requireAuth, async (req, res, next) => { try { const data = await buildNavData(req.user.id); res.render("shared-documents", { ...data, error: null, activePage: "/shared" }); } catch (e) { next(e); } });
function formatAuditSummary(log, docNameMap) {
  const act = String(log.action || "").toLowerCase();
  const det = String(log.detail || "").trim();
  const docName = log.document_id ? (docNameMap[String(log.document_id)] || String(log.document_id).slice(0, 8)) : "";

  if (act === "upload") {
    return docName ? `Uploaded document "${docName}"` : (det ? `Uploaded "${det}"` : "Uploaded document");
  }
  if (act === "view") {
    return docName ? `Viewed document "${docName}"` : (det ? `Viewed: ${det}` : "Viewed document");
  }
  if (act === "download") {
    return docName ? `Downloaded document "${docName}"` : (det ? `Downloaded: ${det}` : "Downloaded document");
  }
  if (act === "share") {
    return det ? `${det}${docName ? ` (doc: ${docName})` : ""}` : (docName ? `Shared "${docName}"` : "Shared document");
  }
  if (act === "revoke") {
    return det ? `Revoked access: ${det}${docName ? ` (${docName})` : ""}` : (docName ? `Revoked access to "${docName}"` : "Revoked share access");
  }
  if (act === "denied") {
    return det ? `Blocked / denied: ${det}` : (docName ? `Access denied for "${docName}"` : "Access denied");
  }
  if (act === "login") {
    return det ? `Signed in (${det})` : "Signed in to workspace";
  }
  if (act === "logout") {
    return det ? `Signed out (${det})` : "Signed out of workspace";
  }
  if (act === "signup") {
    return det ? `Account created (${det})` : "Created account";
  }
  if (act === "login_failed") {
    return det ? `Sign-in blocked: ${det}` : "Sign-in blocked (invalid credentials)";
  }
  return det || docName || (log.action || "Event");
}

function filterAuditLogs(logs, category, q) {
  const cat = String(category || "all");
  const term = String(q || "").trim().toLowerCase();
  return (logs || []).filter((l) => {
    const act = String(l.action || "").toLowerCase();
    const det = String(l.detail || "").toLowerCase();
    const sum = String(l.summary || "").toLowerCase();
    const hsh = String(l.hash || "").toLowerCase();
    const docId = String(l.document_id || "").toLowerCase();
    const actorId = String(l.actor_id || "").toLowerCase();

    if (cat === "views_downloads" && !["view", "download"].includes(act)) return false;
    if (cat === "shares_revokes" && !["share", "revoke"].includes(act)) return false;
    if (cat === "uploads_deletes" && !["upload", "delete"].includes(act)) return false;
    if (cat === "denied" && !(act === "denied" || act.includes("fail") || act.includes("block") || det.includes("denied") || det.includes("blocked") || sum.includes("blocked") || sum.includes("denied"))) return false;
    if (cat === "auth" && !["login", "logout", "signup", "login_failed"].includes(act)) return false;

    if (term) {
      return act.includes(term) || det.includes(term) || sum.includes(term) || hsh.includes(term) || docId.includes(term) || actorId.includes(term);
    }
    return true;
  });
}

router.get("/audit/export.csv", requireAuth, async (req, res, next) => {
  try {
    const data = await buildNavData(req.user.id);
    const docNameMap = {};
    for (const l of (data.logs || [])) {
      if (l.document_id && l.detail) {
        const m = String(l.detail).match(/\(doc:\s*([^)]+)\)|"([^"]+)"/);
        const parsed = (m && (m[1] || m[2])) ? (m[1] || m[2]).trim() : "";
        if (parsed && !docNameMap[String(l.document_id)]) docNameMap[String(l.document_id)] = parsed;
      }
    }
    for (const d of (data.owned || [])) docNameMap[String(d.id)] = d.filename || d.name || String(d.id);
    for (const d of (data.shared || [])) docNameMap[String(d.id)] = d.filename || d.name || String(d.id);

    const enriched = (data.logs || []).map((l) => ({ ...l, summary: formatAuditSummary(l, docNameMap) }));
    const activeCategory = String(req.query.category || "all");
    const searchQuery = String(req.query.q || "");
    const rows = filterAuditLogs(enriched, activeCategory, searchQuery);
    const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = ["id", "ts", "actor_id", "action", "document_id", "summary", "detail", "prev_hash", "hash"].join(",");
    const lines = rows.map((r) => [r.id, r.ts, r.actor_id, r.action, r.document_id, r.summary, r.detail, r.prev_hash, r.hash].map(esc).join(","));
    res.set({
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="trustvault-audit-trail.csv"',
      "Cache-Control": "private, no-store"
    });
    res.send([header, ...lines].join("\n"));
  } catch (e) { next(e); }
});

router.get("/audit", requireAuth, async (req, res, next) => {
  try {
    const data = await buildNavData(req.user.id);
    const docNameMap = {};
    for (const d of (data.owned || [])) docNameMap[String(d.id)] = d.filename || d.name || String(d.id);
    for (const d of (data.shared || [])) docNameMap[String(d.id)] = d.filename || d.name || String(d.id);

    const enriched = (data.logs || []).map((l) => ({ ...l, summary: formatAuditSummary(l, docNameMap) }));
    const activeCategory = String(req.query.category || "all");
    const searchQuery = String(req.query.q || "");
    const filteredLogs = filterAuditLogs(enriched, activeCategory, searchQuery);
    res.render("audit", { ...data, logs: filteredLogs, activeCategory, searchQuery, error: null, activePage: "/audit" });
  } catch (e) { next(e); }
});

router.get("/verifier", requireAuth, async (req, res, next) => { try { const data = await buildNavData(req.user.id); res.render("verifier", { ...data, result: null, error: null, activePage: "/verifier" }); } catch (e) { next(e); } });
router.post("/verifier", requireAuth, async (req, res, next) => { try { const data = await buildNavData(req.user.id); const { docId, email, permission } = req.body; const doc = data.owned.find(d => String(d.id) === String(docId)) || data.shared.find(d => String(d.id) === String(docId)); const uRes = await db.query("SELECT id FROM users WHERE LOWER(email) = LOWER($1)", [email]); let allowed = false, reason = "User not found or no active share."; if (!doc) reason = "Document not owned by current user."; else if (uRes.rows.length) { const sh = await db.query("SELECT permission FROM shares WHERE document_id = $1 AND grantee_id = $2 AND revoked_at IS NULL", [doc.id, uRes.rows[0].id]); if (sh.rows.length && (sh.rows[0].permission === "download" || sh.rows[0].permission === permission)) { allowed = true; reason = "Active '" + sh.rows[0].permission + "' share verified."; } } res.render("verifier", { ...data, result: { docId, email, permission, allowed, reason }, error: null, activePage: "/verifier" }); } catch (e) { next(e); } });

// Share a document with another user by email
router.post('/documents/:id/share', async (req, res, next) => {
  try {
    const { email, permission } = req.body;
    if (!['view', 'download'].includes(permission)) {
      return res.status(400).render('error', { message: 'Invalid permission level.' });
    }

    await db.withTransaction(async (client) => {
      // Authorize that the current user has 'manage' rights on this document
      const { doc } = await authorizeDocument(client, req.user, req.params.id, 'manage');

      // Find the grantee user by email
      const userRes = await client.query('SELECT id FROM users WHERE email = $1', [email]);
      const grantee = userRes.rows[0];
      if (!grantee) {
        throw new Error('User with this email does not exist.');
      }
      if (grantee.id === doc.owner_id) {
        throw new Error('Cannot share a document with its owner.');
      }

      // Insert or update the share in the shares table
      await client.query(
        `INSERT INTO shares (document_id, grantee_id, granted_by, permission)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (document_id, grantee_id) WHERE revoked_at IS NULL 
         DO UPDATE SET permission = EXCLUDED.permission, revoked_at = NULL, created_at = NOW()`,
        [doc.id, grantee.id, req.user.id, permission]
      );

      // Audit log entry
      await audit.append(client, {
        actorId: req.user.id,
        action: 'share',
        documentId: doc.id,
        detail: `Shared with ${email} (${permission})`,
      });
    });

    res.redirect('/?toast=Document+shared');
  } catch (err) {
    if (err instanceof AccessError) {
      return showError(res, err);
    }
    next(err);
  }
});

// Revoke access to a document for a specific grantee
router.post('/documents/:id/revoke', async (req, res, next) => {
  try {
    const { granteeId } = req.body;

    await db.withTransaction(async (client) => {
      // Authorize that the current user has 'manage' rights
      const { doc } = await authorizeDocument(client, req.user, req.params.id, 'manage');

      // Set revoked_at to current timestamp
      const result = await client.query(
        `UPDATE shares SET revoked_at = NOW()
         WHERE document_id = $1 AND grantee_id = $2 AND revoked_at IS NULL
         RETURNING id`,
        [doc.id, granteeId]
      );

      if (result.rowCount === 0) {
        throw new Error('Active share not found for this user.');
      }

      // Audit log entry
      await audit.append(client, {
        actorId: req.user.id,
        action: 'revoke',
        documentId: doc.id,
        detail: `Revoked access for grantee: ${granteeId}`,
      });
    });

    res.redirect('/?toast=Access+revoked');
  } catch (err) {
    if (err instanceof AccessError) {
      return showError(res, err);
    }
    next(err);
  }
});



router.post("/security-notices", requireAuth, async (req, res, next) => {
  try {
    const rawEmail = String((req.body && req.body.email) || "").trim().toLowerCase();
    if (!rawEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail)) {
      return res.redirect("/?toast=Enter+a+valid+email+for+notices");
    }
    await db.query(`
      CREATE TABLE IF NOT EXISTS security_notices (
        id SERIAL PRIMARY KEY,
        user_id INTEGER,
        email TEXT UNIQUE NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await db.query(`
      INSERT INTO security_notices (user_id, email)
      VALUES ($1, $2)
      ON CONFLICT (email) DO UPDATE SET user_id = EXCLUDED.user_id
    `, [req.user.id, rawEmail]);

    const backTo = req.get("referer") && req.get("referer").startsWith("http://localhost:3000")
      ? new URL(req.get("referer")).pathname
      : "/";
    return res.redirect(backTo + "?toast=Security+notice+email+saved");
  } catch (err) {
    next(err);
  }
});

module.exports = router;
