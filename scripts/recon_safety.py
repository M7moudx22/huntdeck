"""Worker safety and durable uploads; standard library only, no network on import."""
import hashlib
import ipaddress
import json
import math
import os
import pathlib
import shutil
import tempfile
import time


class PolicyError(Exception):
    pass


def filter_candidates(job, values, api, worker):
    if not (job.get("policy") or {}).get("filter_required"):
        return values
    allowed = []
    for start in range(0, len(values), 1000):
        batch = values[start:start + 1000]
        status, reply = api("POST", f"/api/v1/recon/jobs/{job['id']}/filter", {
            "worker": worker, "attempt": job["attempt"], "candidates": batch,
        })
        if status != 200 or not isinstance(reply, dict) or not isinstance(reply.get("allowed"), list):
            raise PolicyError("scope could not be revalidated; no requests were sent")
        if any(not isinstance(v, str) or v not in batch for v in reply["allowed"]):
            raise PolicyError("invalid scope-filter response; no requests were sent")
        if reply.get("policy") is not None:
            job["policy"] = reply["policy"]
        allowed.extend(reply["allowed"])
        if len(reply["allowed"]) != len(batch):
            job["_coverage_limited"] = True
    return list(dict.fromkeys(allowed))


def policy_args(job, args):
    """Apply program traffic rules last; redirects need a separate scope check."""
    policy = job.get("policy")
    if not policy:
        return list(args)
    rate = float(policy.get("rate_limit") or 0)
    out, skip = [], False
    value_flags = {"-rl", "-rate-limit", "-rlm", "-rate-limit-minute"}
    redirect_flags = {"-fr", "-follow-redirects", "-fhr", "-follow-host-redirects", "-nf", "-no-fallback"}
    for arg in args:
        if skip:
            skip = False
            continue
        flag = arg.split("=", 1)[0]
        if flag in value_flags and rate:
            skip = "=" not in arg
            continue
        if flag in redirect_flags:
            continue
        out.append(arg)
    out.append("-nfs")  # do not silently probe another scheme than the checked URL
    if not math.isfinite(rate) or rate < 0 or (0 < rate < 1 / 60):
        raise PolicyError("program request limit cannot be enforced by this httpx version")
    if rate:
        out.extend(["-rl", str(max(1, math.floor(rate))), "-rlm", str(max(1, math.floor(rate * 60)))])
    for name, value in (("User-Agent", policy.get("user_agent")), ("", policy.get("header"))):
        if not value:
            continue
        if any(c in value for c in "\r\n\x00") or (not name and ":" not in value):
            raise PolicyError("program required header is invalid; refusing to probe")
        out.extend(["-H", f"{name}: {value}" if name else value])
    return out


def expand_probes(values):
    out = []
    for value in values:
        if "://" in value:
            out.append(value)
            continue
        try:
            if ipaddress.ip_address(value).version == 6:
                value = "[" + value + "]"
        except ValueError:
            pass
        out.extend(["https://" + value, "http://" + value])
    return list(dict.fromkeys(out))


def redact(text, job):
    for key in ("header", "user_agent"):
        value = (job.get("policy") or {}).get(key) or ""
        if value:
            text = text.replace(value, "[redacted]")
            if key == "header" and ":" in value:
                secret = value.split(":", 1)[1].strip()
                if secret:
                    text = text.replace(secret, "[redacted]")
    return text


def private_json(path, data):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def upload(root, job, body, api):
    """Keep a private durable copy until acknowledged. Retrying is idempotent."""
    path = pathlib.Path(root) / ".pending" / f"{job['id']}-{body['attempt']}.json"
    private_json(path, {"id": job["id"], "body": body})
    status, reply = api("POST", f"/api/v1/recon/jobs/{job['id']}/complete", body, timeout=600)
    if status in (200, 404, 409):
        path.unlink(missing_ok=True)
    if status == 200:
        shutil.rmtree(pathlib.Path(root) / ".checkpoints" / str(int(job["id"])), ignore_errors=True)
    return status, reply


def retry_uploads(root, api):
    """Run before the restart heartbeat can reassign a still-pending upload."""
    for path in sorted((pathlib.Path(root) / ".pending").glob("*.json")):
        try:
            doc = json.loads(path.read_text())
            status, _ = api("POST", f"/api/v1/recon/jobs/{int(doc['id'])}/complete", doc["body"], timeout=600)
        except (OSError, ValueError, KeyError):
            return False
        if status not in (200, 404, 409):
            return False
        path.unlink(missing_ok=True)
        if status == 200:
            shutil.rmtree(pathlib.Path(root) / ".checkpoints" / str(int(doc["id"])), ignore_errors=True)
    return True


def checkpoint_path(root, job, stage, values):
    key = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
    return pathlib.Path(root) / ".checkpoints" / str(job["id"]) / f"{stage}-{key}.json"


def load_checkpoint(path):
    try:
        if time.time() - path.stat().st_mtime < 86400:
            return json.loads(path.read_text())
    except (OSError, ValueError):
        pass
    return None


def check_storage(root, maximum=0, min_free=0):
    root = pathlib.Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if min_free and shutil.disk_usage(root).free < min_free:
        raise PolicyError("recon storage has insufficient free space; clean up worker files before resuming")
    if maximum:
        total = 0
        for path in root.rglob("*"):
            if path.is_file() and not path.is_symlink():
                total += path.stat().st_size
                if total >= maximum:
                    raise PolicyError("recon storage budget reached; clean up worker files before resuming")
