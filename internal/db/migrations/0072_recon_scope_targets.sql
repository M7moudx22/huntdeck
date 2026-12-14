-- The rest of a program's in-scope assets: IP ranges (cidr_targets, a JSON
-- array of CIDRs) and URLs whose host is a wildcard (url_patterns, a JSON
-- array of {scheme, host, path}), whose path the worker applies to the hosts
-- subfinder finds. Neither has a single host to probe as listed.
ALTER TABLE recon_jobs ADD COLUMN cidr_targets TEXT NOT NULL DEFAULT '[]';
ALTER TABLE recon_jobs ADD COLUMN url_patterns TEXT NOT NULL DEFAULT '[]';
