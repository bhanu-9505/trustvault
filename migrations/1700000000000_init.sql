-- Up Migration

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text NOT NULL,
  password_hash text NOT NULL,
  role          text NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_lower_key ON users (lower(email));

CREATE TABLE documents (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id   uuid NOT NULL REFERENCES users(id),
  filename   text NOT NULL,
  mime_type  text NOT NULL,
  size_bytes integer NOT NULL,
  content    bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX documents_owner_idx ON documents (owner_id);

CREATE TABLE shares (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id uuid NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  grantee_id  uuid NOT NULL REFERENCES users(id),
  granted_by  uuid NOT NULL REFERENCES users(id),
  permission  text NOT NULL CHECK (permission IN ('view', 'download')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  revoked_at  timestamptz
);
-- At most one ACTIVE share per (document, user). Revoked rows are kept as history.
CREATE UNIQUE INDEX shares_active_key ON shares (document_id, grantee_id) WHERE revoked_at IS NULL;
CREATE INDEX shares_grantee_idx ON shares (grantee_id);

-- No foreign keys on purpose: audit rows must survive deletion of documents.
CREATE TABLE audit_log (
  id          bigserial PRIMARY KEY,
  ts          timestamptz NOT NULL,
  actor_id    uuid,
  action      text NOT NULL CHECK (action IN
                ('signup','login','login_failed','upload','share','revoke','view','download','delete','denied')),
  document_id uuid,
  detail      text NOT NULL DEFAULT '',
  prev_hash   text NOT NULL,
  hash        text NOT NULL UNIQUE,
  -- Two rows can never claim the same predecessor, so the chain cannot fork.
  CONSTRAINT audit_log_prev_hash_key UNIQUE (prev_hash)
);
CREATE INDEX audit_log_document_idx ON audit_log (document_id);

CREATE FUNCTION audit_log_block_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_block_mutation();

CREATE TRIGGER audit_log_no_truncate
  BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_block_mutation();

-- Server-side login sessions (used by connect-pg-simple).
CREATE TABLE "session" (
  "sid"    varchar NOT NULL PRIMARY KEY,
  "sess"   json NOT NULL,
  "expire" timestamp(6) NOT NULL
);
CREATE INDEX "IDX_session_expire" ON "session" ("expire");

-- Down Migration

DROP TABLE IF EXISTS "session";
DROP TABLE IF EXISTS audit_log;
DROP FUNCTION IF EXISTS audit_log_block_mutation();
DROP TABLE IF EXISTS shares;
DROP TABLE IF EXISTS documents;
DROP TABLE IF EXISTS users;
