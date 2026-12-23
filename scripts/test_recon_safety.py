import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import recon_safety as safety


class WorkerSafetyTests(unittest.TestCase):
    def test_filter_fails_closed_and_checks_assignment(self):
        job = {"id": 7, "attempt": 3, "policy": {"filter_required": True}}
        calls = []

        def api(method, path, body):
            calls.append((method, path, body))
            return 200, {"allowed": ["api.example.com"]}

        self.assertEqual(safety.filter_candidates(job, ["api.example.com", "excluded.example.com"], api, "test"), ["api.example.com"])
        self.assertEqual(calls[0][2]["attempt"], 3)
        self.assertTrue(job["_coverage_limited"])
        for status, reply in ((0, None), (409, {}), (200, {"allowed": ["other.example.com"]})):
            with self.subTest(status=status), self.assertRaises(safety.PolicyError):
                safety.filter_candidates(job, ["api.example.com"], lambda *a: (status, reply), "test")

    def test_rate_headers_redirects_and_redaction(self):
        job = {"policy": {"rate_limit": 2, "header": "X-Test: fake-private-value", "user_agent": "test-agent"}}
        args = safety.policy_args(job, ["-rl", "200", "-fr", "-rlm=9000", "-fhr=true", "-t", "5"])
        self.assertEqual(args[args.index("-rl") + 1], "2")
        self.assertNotIn("-fr", args)
        self.assertNotIn("-fhr=true", args)
        self.assertIn("X-Test: fake-private-value", args)
        self.assertNotIn("fake-private-value", safety.redact("X-Test: fake-private-value", job))
        with self.assertRaises(safety.PolicyError):
            safety.policy_args({"policy": {"header": "X-Test: fake\r\nOther: bad"}}, [])

    def test_upload_recovery_and_idempotent_ack(self):
        job = {"id": 7}
        body = {"attempt": 2, "worker": "test", "results": ["api.example.com"]}
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(safety.upload(td, job, body, lambda *a, **k: (0, None))[0], 0)
            path = pathlib.Path(td) / ".pending/7-2.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(path.read_text())["body"], body)
            self.assertFalse(safety.retry_uploads(td, lambda *a, **k: (503, {})))
            self.assertTrue(path.exists())
            self.assertTrue(safety.retry_uploads(td, lambda *a, **k: (200, {})))
            self.assertFalse(path.exists())

    def test_checkpoints_are_scoped_and_private(self):
        with tempfile.TemporaryDirectory() as td:
            a = safety.checkpoint_path(td, {"id": 1}, "enumeration", ["example.com"])
            b = safety.checkpoint_path(td, {"id": 1}, "enumeration", ["example.net"])
            self.assertNotEqual(a, b)
            safety.private_json(a, ["api.example.com"])
            self.assertEqual(safety.load_checkpoint(a), ["api.example.com"])
            self.assertIsNone(safety.load_checkpoint(b))

    def test_storage_budget_and_ipv6_probes(self):
        self.assertEqual(safety.expand_probes(["2001:db8::1"]), ["https://[2001:db8::1]", "http://[2001:db8::1]"])
        with tempfile.TemporaryDirectory() as td:
            pathlib.Path(td, "capture").write_bytes(b"a" * 20)
            with self.assertRaises(safety.PolicyError):
                safety.check_storage(td, maximum=10)

    def test_parallel_programs_never_share_policy(self):
        spec = importlib.util.spec_from_file_location("worker_batch", pathlib.Path(__file__).with_name("subfinder-worker.py"))
        w = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(w)
        jobs = [{"id": 1, "policy": {"header": "X-Test: one"}}, {"id": 2, "policy": {"header": "X-Test: two"}}]
        with mock.patch.object(w, "run_one") as one:
            w.run_batch(jobs)
            self.assertEqual(one.call_args_list, [mock.call(jobs[0]), mock.call(jobs[1])])

    def test_worker_scope_before_fake_tool_and_disabled_capture(self):
        spec = importlib.util.spec_from_file_location("worker", pathlib.Path(__file__).with_name("subfinder-worker.py"))
        w = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(w)
        job = {"id": 1, "attempt": 2, "policy": {"filter_required": True, "capture_allowed": False}}
        with tempfile.TemporaryDirectory() as td, mock.patch.object(w, "api", return_value=(0, None)), mock.patch.object(w, "start_logged_process") as start:
            root = pathlib.Path(td)
            w.OUT_DIR = root
            err, _ = w.run_httpx_chunk(job, root / "subs.txt", root / "probe.txt", root / "inputs.txt", ["api.example.com"], lambda: False)
            self.assertIn("revalidated", err)
            start.assert_not_called()
            self.assertEqual(w.run_screenshots(job, root, ["https://api.example.com"], lambda: False), "")
            self.assertEqual(job["_capture_status"], "skipped")
            start.assert_not_called()
        self.assertEqual(w.safe_name(".."), "recon")


if __name__ == "__main__":
    unittest.main()
