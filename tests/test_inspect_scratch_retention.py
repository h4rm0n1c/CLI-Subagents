import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cli_subagents import jobs


class ReclaimTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.jobs = self.root / "jobs"
        self.jobs.mkdir()
        self.patch = patch("cli_subagents.jobs.jobs_dir", return_value=self.jobs)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def job(self, name, state="done", age=90000):
        folder = self.jobs / name
        folder.mkdir()
        (folder / "status.json").write_text(json.dumps({
            "job_id": name, "state": state, "finished_at": time.time() - age,
            "updated_at": time.time() - age,
        }), encoding="utf-8")
        for tree in ("inspect-scratch", "host-tmp"):
            child = folder / tree
            child.mkdir()
            (child / "payload").write_bytes(b"payload")
        return folder

    def test_reclaims_old_terminal_job_and_writes_marker(self):
        folder = self.job("old")
        result = jobs.reclaim_inspect_scratch(24)
        self.assertEqual([item["job_id"] for item in result], ["old"])
        self.assertEqual(result[0]["bytes"], len(b"payload") * 2)
        self.assertFalse((folder / "inspect-scratch").exists())
        self.assertFalse((folder / "host-tmp").exists())
        marker = json.loads((folder / "scratch-reclaimed.json").read_text(encoding="utf-8"))
        self.assertEqual(marker["paths"], ["inspect-scratch", "host-tmp"])
        self.assertEqual(marker["bytes"], result[0]["bytes"])

    def test_active_and_younger_jobs_are_kept(self):
        active = self.job("active", "running")
        young = self.job("young", age=3600)
        self.assertEqual(jobs.reclaim_inspect_scratch(24), [])
        self.assertTrue((active / "inspect-scratch").exists())
        self.assertTrue((young / "host-tmp").exists())

    def test_symlinked_scratch_refuses_whole_job_without_following(self):
        folder = self.job("linked")
        outside = self.root / "outside"
        outside.mkdir()
        target = outside / "data"
        target.write_text("stay", encoding="utf-8")
        shutil.rmtree(folder / "inspect-scratch")
        (folder / "inspect-scratch").symlink_to(outside, target_is_directory=True)
        self.assertEqual(jobs.reclaim_inspect_scratch(24), [])
        self.assertTrue(target.exists())
        self.assertTrue((folder / "host-tmp").exists())

    def test_dry_run_reports_without_removing_or_marking(self):
        folder = self.job("dry")
        result = jobs.reclaim_inspect_scratch(24, dry_run=True)
        self.assertEqual(len(result), 1)
        self.assertTrue((folder / "inspect-scratch").exists())
        self.assertFalse((folder / "scratch-reclaimed.json").exists())

    def test_continuation_uses_fresh_scratch_and_reclaim_ignores_its_active_tree(self):
        old = self.job("parent")
        (old / "status.json").write_text(json.dumps({
            "job_id": "parent", "state": "done", "finished_at": time.time() - 90000,
        }), encoding="utf-8")
        jobs.record_continuation("parent", "child")
        child = self.jobs / "child"
        child.mkdir()
        (child / "status.json").write_text(json.dumps({"job_id": "child", "state": "running"}), encoding="utf-8")
        scratch = child / "inspect-scratch"
        scratch.mkdir()
        jobs.reclaim_inspect_scratch(24)
        self.assertFalse((old / "inspect-scratch").exists())
        self.assertTrue(scratch.exists())
        self.assertNotEqual(old / "inspect-scratch", scratch)


if __name__ == "__main__":
    unittest.main()
