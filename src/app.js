require('dotenv').config();
const path = require('path');
const express = require('express');
const session = require('express-session');
const PgStore = require('connect-pg-simple')(session);
const helmet = require('helmet');
const db = require('./db');
const { loadUser, requireAuth } = require('./middleware/requireAuth');

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error('SESSION_SECRET must be set to a random string of at least 32 characters.');
}

const isProd = process.env.NODE_ENV === 'production';
const app = express();

if (isProd) app.set('trust proxy', 1); // behind the hosting proxy, needed for secure cookies
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(helmet());
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(
  session({
    store: new PgStore({ pool: db.pool, tableName: 'session' }),
    name: 'tv.sid',
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true, // not readable from JavaScript
      sameSite: 'lax', // not sent on cross-site POSTs
      secure: isProd, // HTTPS only in production
      maxAge: 8 * 60 * 60 * 1000,
    },
  })
);
app.use(loadUser);
app.use((req, res, next) => { res.locals.currentUser = req.user || null; res.locals.toast = req.query.toast ? String(req.query.toast).slice(0, 60) : null; next(); });

app.use(require('./routes/auth'));
app.use(require('./routes/documents'));

app.use((req, res) => res.status(404).render('error', { message: 'Not found.' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err); // details stay in the server log, never in the response
  res.status(500).render('error', { message: 'Something went wrong.', detail: err && (err.stack || err.message) ? (err.stack || err.message) : String(err) });
});

if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`TrustVault listening on http://localhost:${port}`));
}

module.exports = app;
