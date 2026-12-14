-- The hosts and URLs httpx probes directly for a job, beside the wildcard
-- domains subfinder enumerates. A program's URL, domain and IP assets are
-- probed as listed; only wildcards are handed to subfinder. probe_targets is
-- a JSON array of URLs and hosts.
ALTER TABLE recon_jobs ADD COLUMN probe_targets TEXT NOT NULL DEFAULT '[]';
