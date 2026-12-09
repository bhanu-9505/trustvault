const express = require('express');
const bcrypt = require('bcrypt');
const db = require('../db');
const audit = require('../audit');
const { requireAuth } = require('../middleware/requireAuth');

const router = express.Router();

const BCRYPT_COST = 12;
// Hash of a throwaway string. Logins for unknown emails compare against it so they take
// about as long as real ones (no timing hint about which emails exist).
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', BCRYPT_COST);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateSignup(email, password) {
  if (email.length > 254 || !EMAIL_RE.test(email)) return 'Enter a valid email address.';
  if (password.length < 10) return 'Password must be at least 10 characters.';
  // bcrypt silently ignores everything after 72 bytes, so refuse longer passwords.
  if (Buffer.byteLength(password) > 72) return 'Password must be at most 72 bytes.';
  return null;
}

function regenerate(req) {
  return new Promise((resolve, reject) => req.session.regenerate((e) => (e ? reject(e) : resolve())));
}
function save(req) {
  return new Promise((resolve, reject) => req.session.save((e) => (e ? reject(e) : resolve())));
}

router.get('/signup', (req, res) => {
  if (req.user) return res.redirect('/');
  res.render('signup', { error: null, email: '' });
});

router.post('/signup', async (req, res, next) => {
  try {
    const body = req.body || {};
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    const error = validateSignup(email, password);
    if (error) return res.status(400).render('signup', { error, email });

    const passwordHash = await bcrypt.hash(password, BCRYPT_COST);

    try {
      // The new user and its audit row commit together or not at all.
      await db.withTransaction(async (client) => {
        // The role is never taken from the request: every signup is a normal user.
        const { rows } = await client.query(
          'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id',
          [email, passwordHash]
        );
        await audit.append(client, { actorId: rows[0].id, action: 'signup' });
      });
    } catch (err) {
      if (err.code === '23505') {
        return res.status(409).render('signup', { error: 'That email is already registered.', email });
      }
      throw err;
    }

    res.redirect('/login?registered=1');
  } catch (err) {
    next(err);
  }
});

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');
  const notice = req.query.registered ? 'Account created. Please log in.' : null;
  res.render('login', { error: null, notice, email: '' });
});

router.post('/login', async (req, res, next) => {
  try {
    const body = req.body || {};
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    const { rows } = await db.query(
      'SELECT id, password_hash FROM users WHERE lower(email) = $1',
      [email]
    );
    const user = rows[0];

    const passwordOk = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

    if (!user || !passwordOk || Buffer.byteLength(password) > 72) {
      await db.withTransaction((client) =>
        audit.append(client, {
          actorId: user ? user.id : null,
          action: 'login_failed',
          detail: user ? '' : 'unknown email',
        })
      );
      return res.status(401).render('login', { error: 'Invalid email or password.', notice: null, email });
    }

    await db.withTransaction((client) => audit.append(client, { actorId: user.id, action: 'login' }));

    // New session id on login, so a session id planted before login is useless (session fixation).
    await regenerate(req);
    req.session.userId = user.id;
    await save(req);
    res.redirect('/?toast=Logged+in');
  } catch (err) {
    next(err);
  }
});

// Logout is not one of the audited actions, so it writes no audit row.
router.post('/logout', requireAuth, (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie('tv.sid');
    res.redirect('/login?toast=Logged+out');
  });
});

module.exports = router;
