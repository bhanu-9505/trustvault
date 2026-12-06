// The single place where "may this user do this to this document?" is decided.
// Every route that touches a document must call authorizeDocument().
//
// action: 'view' | 'download' | 'manage'   ('manage' = share, revoke, delete)

class AccessError extends Error {
  constructor(status, reason) {
    super(reason);
    this.status = status; // 404: no access at all, 403: has access, but not at this level
    this.reason = reason;
  }
}

const RANK = { view: 1, download: 2 };

// `client` is a pg client or the pool, so callers can run this inside their transaction.
// Reads the database on every call: nothing is cached, so a revoke takes effect immediately.
// Does not select `content`, so the file bytes are only read after access is granted.
async function authorizeDocument(client, user, documentId, action) {
  if (!user) throw new AccessError(404, 'not_found');

  // A malformed id must not reach the query (it would error); treat it as "no such document".
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (!UUID_RE.test(String(documentId))) throw new AccessError(404, 'not_found');

  const docRes = await client.query(
    'SELECT id, owner_id, filename, mime_type, size_bytes, created_at FROM documents WHERE id = $1',
    [documentId]
  );
  const doc = docRes.rows[0];
  if (!doc) throw new AccessError(404, 'not_found');

  if (doc.owner_id === user.id || user.role === 'admin') {
    return { doc, level: 'owner' };
  }

  // Owner-only operations: a non-owner gets the same 404 as for a document that doesn't exist.
  if (action === 'manage') throw new AccessError(404, 'not_found');

  const shareRes = await client.query(
    `SELECT permission FROM shares
     WHERE document_id = $1 AND grantee_id = $2 AND revoked_at IS NULL`,
    [documentId, user.id]
  );
  const share = shareRes.rows[0];
  if (!share) throw new AccessError(404, 'not_found');

  if (RANK[share.permission] < RANK[action]) throw new AccessError(403, 'insufficient_permission');

  return { doc, level: share.permission };
}

module.exports = { authorizeDocument, AccessError };
