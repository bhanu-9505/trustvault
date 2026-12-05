const db = require('../db');

// Loads the logged-in user from the database on every request. The session only stores the
// user id, so deleted users and role changes take effect immediately.
async function loadUser(req, res, next) {
  req.user = null;
  res.locals.user = null;
  try {
    if (req.session && req.session.userId) {
      const { rows } = await db.query(
        'SELECT id, email, role FROM users WHERE id = $1',
        [req.session.userId]
      );
      if (rows.length) {
        req.user = rows[0];
        res.locals.user = rows[0];
      } else {
        delete req.session.userId; // stale session for a user that no longer exists
      }
    }
    next();
  } catch (err) {
    next(err);
  }
}

function requireAuth(req, res, next) {
  if (!req.user) return res.redirect('/login');
  next();
}

module.exports = { loadUser, requireAuth };
