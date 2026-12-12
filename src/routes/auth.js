const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const { rateLimit } = require('express-rate-limit');
const db = require('../db');
const audit = require('../audit');
const { requireAuth } = require('../middleware/requireAuth');

const router = express.Router();

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 10, // max 10 POST attempts per window per IP
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  handler: (req, res) => {
    const isSignup = req.path === '/signup';
    const message = 'Too many attempts. Please try again in 15 minutes.';
    const email = String((req.body && req.body.email) || '').trim().toLowerCase();
    if (isSignup) {
      return res.status(429).render('signup', { error: message, email });
    }
    return res.status(429).render('login', { error: message, notice: null, email });
  },
});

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

router.post('/signup', authLimiter, async (req, res, next) => {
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

router.post('/login', authLimiter, async (req, res, next) => {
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


router.get("/auth/google", async (req, res, next) => {
  try {
    const cid = process.env.GOOGLE_CLIENT_ID || "";
    if (!cid || cid.startsWith("YOUR_") || !process.env.GOOGLE_CALLBACK_URL) {
      return res.status(200).render("login", {
        error: "Google OAuth keys are not configured yet. Sign in with your email and password below, or add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to .env.",
        notice: null,
        email: ""
      });
    }
    const state = crypto.randomBytes(16).toString("hex");
    req.session.oauthState = state;
    await save(req);
    const q = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      redirect_uri: process.env.GOOGLE_CALLBACK_URL,
      response_type: "code",
      scope: "openid email profile",
      state,
      prompt: "select_account"
    });
    res.redirect("https://accounts.google.com/o/oauth2/v2/auth?" + q.toString());
  } catch (e) { next(e); }
});

router.get("/auth/google/callback", async (req, res, next) => {
  try {
    const { code, state } = req.query;
    if (!code || !state || state !== req.session.oauthState) {
      return res.status(400).render("login", { error: "Invalid Google sign-in state.", notice: null, email: "" });
    }
    delete req.session.oauthState;
    const tRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code: String(code),
        client_id: String(process.env.GOOGLE_CLIENT_ID || "").trim(),
        client_secret: String(process.env.GOOGLE_CLIENT_SECRET || "").trim(),
        redirect_uri: String(process.env.GOOGLE_CALLBACK_URL || "").trim(),
        grant_type: "authorization_code"
      })
    });
    const tData = await tRes.json();
    if (!tRes.ok || !tData.access_token) {
      console.error("Google token exchange error:", tData);
      return res.status(401).render("login", { error: "Google token exchange failed: " + (tData.error_description || tData.error || "unknown"), notice: null, email: "" });
    }
    const uRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: "Bearer " + tData.access_token }
    });
    const prof = await uRes.json();
    const email = String(prof.email || "").trim().toLowerCase();
    if (!uRes.ok || !email || prof.email_verified === false) {
      return res.status(401).render("login", { error: "Verified Google email required.", notice: null, email: "" });
    }
    let userId;
    await db.withTransaction(async (client) => {
      const ex = await client.query("SELECT id FROM users WHERE lower(email) = $1", [email]);
      if (ex.rows.length > 0) {
        userId = ex.rows[0].id;
        await audit.append(client, { actorId: userId, action: "login", detail: "google_oauth" });
      } else {
        const pwHash = await bcrypt.hash(crypto.randomBytes(24).toString("hex"), BCRYPT_COST);
        const ins = await client.query("INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id", [email, pwHash]);
        userId = ins.rows[0].id;
        await audit.append(client, { actorId: userId, action: "signup", detail: "google_oauth" });
      }
    });
    await regenerate(req);
    req.session.userId = userId;
    await save(req);
    res.redirect("/?toast=Logged+in");
  } catch (e) { next(e); }
});

module.exports = router;
