const db = require('../src/db');
const audit = require('../src/audit');

(async () => {
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    await audit.append(client, { action: 'login', detail: 'smoke 1' });
    await audit.append(client, { action: 'view', detail: 'smoke 2' });
    console.log('chain check (expect ok: true):', await audit.verifyChain(client));
    await client.query('ROLLBACK');
  } finally {
    client.release();
    await db.pool.end();
  }
})().catch((e) => {
  console.error('FAILED:', e.message);
  process.exit(1);
});
