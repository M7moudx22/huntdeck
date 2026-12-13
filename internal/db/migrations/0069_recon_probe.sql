-- What the worker's httpx probe of a run's subdomains saved, and why it
-- failed where it did. The probe is a second step after subfinder: its own
-- file beside the run's, with the screenshots httpx wrote.
ALTER TABLE recon_jobs ADD COLUMN probe_path TEXT NOT NULL DEFAULT '';
ALTER TABLE recon_jobs ADD COLUMN probe_error TEXT NOT NULL DEFAULT '';
