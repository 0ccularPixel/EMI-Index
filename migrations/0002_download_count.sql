-- Apply once to existing emi-index D1 databases.
ALTER TABLE versions ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0;
