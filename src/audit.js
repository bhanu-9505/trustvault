const crypto = require('crypto');

const GENESIS_HASH = '0'.repeat(64);

// hash = sha256(previous hash + canonical JSON of this entry).
// Changing any past row breaks every hash after it.
function computeHash(prevHash, entry) {
  const payload = JSON.stringify([
    entry.ts,
    entry.actorId,
    entry.action,
    entry.documentId,
    entry.detail,
  ]);
  return crypto.createHash('sha256').update(prevHash + payload).digest('hex');
}

// Appends one audit row. `client` MUST be inside a transaction (see db.withTransaction),
// so the row commits or rolls back together with the action it describes.
async function append(client, { actorId = null, action, documentId = null, detail = '' }) {
  // Serialise writers: only one transaction at a time can extend the chain.
  await client.query("SELECT pg_advisory_xact_lock(hashtext('audit_log'))");

  const last = await client.query('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1');
  const prevHash = last.rows.length ? last.rows[0].hash : GENESIS_HASH;

  const ts = new Date().toISOString();
  const hash = computeHash(prevHash, { ts, actorId, action, documentId, detail });

  await client.query(
    `INSERT INTO audit_log (ts, actor_id, action, document_id, detail, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [ts, actorId, action, documentId, detail, prevHash, hash]
  );
}

// Recomputes the whole chain. Returns { ok: true, entries, head } or { ok: false, brokenAtId }.
async function verifyChain(client) {
  const { rows } = await client.query(
    `SELECT id, ts, actor_id, action, document_id, detail, prev_hash, hash
     FROM audit_log ORDER BY id`
  );
  let prev = GENESIS_HASH;
  for (const r of rows) {
    const expected = computeHash(prev, {
      ts: r.ts.toISOString(),
      actorId: r.actor_id,
      action: r.action,
      documentId: r.document_id,
      detail: r.detail,
    });
    if (r.prev_hash !== prev || r.hash !== expected) {
      return { ok: false, brokenAtId: r.id, entries: rows.length };
    }
    prev = r.hash;
  }
  return { ok: true, entries: rows.length, head: prev };
}

module.exports = { append, verifyChain, computeHash, GENESIS_HASH };
