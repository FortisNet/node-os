#!/usr/bin/env python3
"""Test release promotion and the scope of Actions artifact cleanup offline."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import release_artifacts


REPO = "FortisNet/node-os"
SHA = "a" * 40
VERSION = "v0.2.0"


def run(run_id, **overrides):
    return {"id": run_id, "path": release_artifacts.WORKFLOW_PATH, "run_number": run_id,
            "head_branch": "main", "event": "push", "status": "completed", "conclusion": "success",
            "head_sha": SHA, "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
            **overrides}


def artifact(name, artifact_id, *, digest=None, expired=False):
    return {"name": name, "id": artifact_id, "expired": expired, "digest": digest or "sha256:" + "1" * 64}


class ReleaseArtifactsTest(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA})
        environment.start()
        self.addCleanup(environment.stop)

    def test_receipt_requires_the_same_commit_version_ids_and_digests(self):
        original = [artifact("orchestrator-x86_64", 11), artifact("orchestrator-aarch64", 12), artifact("images", 13)]
        with TemporaryDirectory() as directory, patch.object(release_artifacts, "run_artifacts") as artifacts:
            artifacts.return_value = original
            path = Path(directory) / "release-inputs.json"
            path.write_text(json.dumps(release_artifacts.receipt(7, SHA, VERSION, "yes")), encoding="utf-8")
            self.assertEqual(release_artifacts.verify_receipt(path, 7, SHA, VERSION, "yes"), "11,12,13")
            for sha, version, images in (("b" * 40, VERSION, "yes"), (SHA, "v0.2.1", "yes"), (SHA, VERSION, "no")):
                with self.subTest(sha=sha, version=version, images=images):
                    with self.assertRaisesRegex(ValueError, "receipt differs"):
                        release_artifacts.verify_receipt(path, 7, sha, version, images)
            for changed in (artifact("images", 14), artifact("images", 13, digest="sha256:" + "2" * 64)):
                artifacts.return_value = [*original[:2], changed]
                with self.assertRaisesRegex(ValueError, "receipt differs"):
                    release_artifacts.verify_receipt(path, 7, SHA, VERSION, "yes")

    def test_only_matching_successful_main_push_with_live_receipt_is_eligible(self):
        rows = [run(9, event="pull_request"), run(8, head_repository={"full_name": "fork/node-os"}),
                run(7, head_sha="b" * 40), run(6, conclusion="failure"), run(5, status="in_progress"),
                run(4), run(3)]
        with patch.object(release_artifacts, "api", side_effect=[
            [{"workflow_runs": rows}],
            [{"artifacts": [artifact("tested-release", 41, expired=True)]}],
            [{"artifacts": [artifact("tested-release", 31)]}],
        ]) as api:
            self.assertEqual(release_artifacts.find_tested_run(SHA), (3, 31))
            self.assertIn("branch=main&event=push", api.call_args_list[0].args[0])

    def test_cleanup_keeps_current_and_previous_successful_main_artifacts(self):
        older = [run(5), run(4), run(3, conclusion="failure"), run(2),
                 run(1, event="workflow_dispatch"), run(6, status="pending"), run(8)]
        with patch.object(release_artifacts, "api", side_effect=[
            run(5, status="in_progress"), [{"workflow_runs": older}],
            [{"artifacts": [artifact("images", 40)]}],
            [{"artifacts": [artifact("images", 30)]}],
            [{"artifacts": [artifact("images", 20), artifact("report", 21, expired=True)]}],
        ]), patch.object(release_artifacts.subprocess, "run") as delete:
            release_artifacts.prune_main_artifacts(5)
        deleted = [call.args[0][-1] for call in delete.call_args_list]
        self.assertEqual(deleted, [f"repos/{REPO}/actions/artifacts/{artifact_id}" for artifact_id in (30, 20)])


if __name__ == "__main__":
    unittest.main()
