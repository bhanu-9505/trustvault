const db = require('../src/db');
const audit = require('../src/audit');

(async () => {
  const { rows } = await db.query(
    'SELECT id, ts, action, actor_id FROM audit_log ORDER BY id DESC LIMIT 10'
  );
  console.table(rows);
  const client = await db.pool.connect();
  try {
    console.log('chain:', await audit.verifyChain(client));
  } finally {
    client.release();
    await db.pool.end();
  }
})().catch((e) => {
  console.error('FAILED:', e.message);
  process.exit(1);
});
