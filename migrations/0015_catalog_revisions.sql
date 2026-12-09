-- Catalog revisions and dedicated sender credentials.
--
-- A revision stores the catalog document. It does not store a sender secret.
-- A credential row stores ciphertext. An audit row stores the operation and
-- the credential id, never the secret. Rollback inserts a new revision that
-- points at an older document. It does not mark a revoked credential usable.

CREATE TABLE catalog_revisions (
  id INTEGER PRIMARY KEY,
  document TEXT NOT NULL,
  hash TEXT NOT NULL,
  author TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- One row. revision_id stays null until a document is published.
-- generation starts at 0 and increases on every committed change.
CREATE TABLE catalog_head (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  revision_id INTEGER REFERENCES catalog_revisions(id),
  generation INTEGER NOT NULL
);

CREATE TABLE catalog_credentials (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  nonce BLOB,
  ciphertext BLOB,
  usable INTEGER NOT NULL CHECK (usable IN (0, 1))
);

CREATE INDEX catalog_credentials_project ON catalog_credentials (project_id);

CREATE TABLE catalog_audits (
  seq INTEGER PRIMARY KEY,
  operation TEXT NOT NULL,
  credential_id TEXT,
  previous_credential_id TEXT,
  revision_id INTEGER,
  at INTEGER NOT NULL
);
