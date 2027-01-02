PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  github_id TEXT PRIMARY KEY,
  login TEXT NOT NULL,
  display_name TEXT,
  avatar_url TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS mods (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  about TEXT NOT NULL DEFAULT '',
  logo_key TEXT,
  repository TEXT,
  homepage TEXT,
  source_url TEXT,
  community_url TEXT,
  developers_json TEXT NOT NULL DEFAULT '[]',
  tags_json TEXT NOT NULL DEFAULT '[]',
  featured INTEGER NOT NULL DEFAULT 0,
  hidden INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS versions (
  id TEXT PRIMARY KEY,
  mod_id TEXT NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
  version TEXT NOT NULL,
  geode TEXT NOT NULL DEFAULT '*',
  gd_json TEXT NOT NULL DEFAULT '{}',
  description TEXT NOT NULL DEFAULT '',
  changelog TEXT NOT NULL DEFAULT '',
  download_url TEXT NOT NULL,
  package_key TEXT,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','rejected','unlisted')),
  scan_status TEXT NOT NULL DEFAULT 'pending' CHECK(scan_status IN ('pending','clean','malicious','unavailable','error')),
  scan_id TEXT,
  scan_json TEXT,
  download_count INTEGER NOT NULL DEFAULT 0,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  early_load INTEGER NOT NULL DEFAULT 0,
  requires_patching INTEGER NOT NULL DEFAULT 0,
  api INTEGER NOT NULL DEFAULT 0,
  dependencies_json TEXT NOT NULL DEFAULT '[]',
  incompatibilities_json TEXT NOT NULL DEFAULT '[]',
  submitter_id TEXT NOT NULL REFERENCES users(github_id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(mod_id, version)
);

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  mod_id TEXT NOT NULL,
  version_id TEXT NOT NULL,
  submitter_id TEXT NOT NULL REFERENCES users(github_id),
  source_url TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',
  reason TEXT,
  scan_status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_versions_mod_status ON versions(mod_id, status);
CREATE INDEX IF NOT EXISTS idx_versions_submitter ON versions(submitter_id);
CREATE INDEX IF NOT EXISTS idx_submissions_state ON submissions(state, created_at);
CREATE INDEX IF NOT EXISTS idx_mods_updated ON mods(updated_at);

CREATE TABLE IF NOT EXISTS profile_follows (
  follower_id TEXT NOT NULL REFERENCES users(github_id) ON DELETE CASCADE,
  followed_id TEXT NOT NULL REFERENCES users(github_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (follower_id, followed_id),
  CHECK (follower_id <> followed_id)
);
CREATE INDEX IF NOT EXISTS idx_profile_follows_followed ON profile_follows(followed_id);
