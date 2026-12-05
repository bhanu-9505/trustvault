require('dotenv').config();
const { Pool } = require('pg');

if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is not set. Copy .env.example to .env and fill it in.');
}

// TLS behaviour comes from the sslmode in DATABASE_URL (verify-full: the server certificate is checked).
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// Runs fn(client) inside one transaction: commit if it resolves, rollback if it throws.
// Every state change and its audit row must go through this so they succeed or fail together.
async function withTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

module.exports = {
  pool,
  query: (text, params) => pool.query(text, params),
  withTransaction,
};
