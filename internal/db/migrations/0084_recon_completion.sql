-- Completeness is explicit. Legacy uploads may add/update, never infer removals.
ALTER TABLE recon_jobs ADD COLUMN attempt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE recon_jobs ADD COLUMN enumeration_complete INTEGER NOT NULL DEFAULT 0;
ALTER TABLE recon_jobs ADD COLUMN probe_complete INTEGER NOT NULL DEFAULT 0;
ALTER TABLE recon_jobs ADD COLUMN capture_status TEXT NOT NULL DEFAULT 'unknown';
