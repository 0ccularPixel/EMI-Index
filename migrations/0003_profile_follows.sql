CREATE TABLE IF NOT EXISTS profile_follows (
  follower_id TEXT NOT NULL REFERENCES users(github_id) ON DELETE CASCADE,
  followed_id TEXT NOT NULL REFERENCES users(github_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (follower_id, followed_id),
  CHECK (follower_id <> followed_id)
);
CREATE INDEX IF NOT EXISTS idx_profile_follows_followed ON profile_follows(followed_id);
