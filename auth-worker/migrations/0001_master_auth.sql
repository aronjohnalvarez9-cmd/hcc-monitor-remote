CREATE TABLE master_devices (
  email TEXT PRIMARY KEY NOT NULL,
  google_sub TEXT UNIQUE NOT NULL,
  device_id TEXT NOT NULL,
  bound_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);

CREATE TABLE master_sessions (
  token_hash TEXT PRIMARY KEY NOT NULL,
  email TEXT NOT NULL,
  device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (email) REFERENCES master_devices(email) ON DELETE CASCADE
);

CREATE INDEX master_sessions_expiry_idx ON master_sessions(expires_at);
