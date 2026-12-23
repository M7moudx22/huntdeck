#!/usr/bin/env python3
"""Offline pre-publication check. Reports paths only, never matched values."""
import pathlib
import re
import subprocess
import sys


def main():
    paths = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]).decode().split("\0")
    patterns = [
        rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        rb"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})",
        rb"AKIA[A-Z0-9]{16}",
    ]
    secrets = []
    env = pathlib.Path(".env")
    if env.is_file():
        for line in env.read_text().splitlines():
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.*)", line)
            if m and re.search(r"PASSWORD|TOKEN|SECRET|COOKIE|WEBHOOK|API_KEY|PROXY", m[1], re.I):
                value = m[2].strip().strip("\"'").encode()
                if len(value) >= 8:
                    secrets.append(value)
    bad = set()
    for name in filter(None, paths):
        p = pathlib.Path(name)
        if p.name.startswith(".env") and p.name != ".env.example":
            bad.add(name)
        if any(v in p.parts for v in ("data", "sessions", "backups", "__pycache__")) or p.suffix in (".db", ".sqlite", ".tgz", ".pyc") or p.name == "secret.key":
            bad.add(name)
        if not p.is_file():
            continue
        content = p.read_bytes()
        if any(re.search(pattern, content) for pattern in patterns) or any(v in content for v in secrets):
            bad.add(name)
    if bad:
        print("Publication blocked; inspect these paths privately:", *sorted(bad), sep="\n", file=sys.stderr)
        return 1
    print("Offline secret/path checks passed (not a guarantee that all private data is absent).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
