-- Local scope additions are never overwritten by platform polling or seeded.
ALTER TABLE scope_entries ADD COLUMN manual INTEGER NOT NULL DEFAULT 0 CHECK (manual IN (0, 1));
