#!/usr/bin/env python3
"""Record, verify and retain GitHub Actions artifacts from main builds."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode


WORKFLOW_PATH = ".github/workflows/build.yml"
RECEIPT_NAME = "tested-release"
ARCHITECTURES = ("x86_64", "aarch64")
VERSION_PATTERN = r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z][0-9A-Za-z.+-]*)?"


def api(endpoint, *, paginated=False):
    command = ["gh", "api"]
    if paginated:
        command.extend(("--paginate", "--slurp"))
    command.append(f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/{endpoint}")
    return json.loads(subprocess.check_output(command, text=True))


def main_runs(**filters):
    parameters = urlencode(dict(branch="main", event="push", per_page=100, **filters))
    return [run for page in api(f"workflows/build.yml/runs?{parameters}", paginated=True)
            for run in page["workflow_runs"] if is_main_build(run)]


def is_main_build(run):
    return (run["path"] == WORKFLOW_PATH and run["head_branch"] == "main" and run["event"] == "push"
            and run["repository"]["full_name"] == os.environ["GITHUB_REPOSITORY"]
            and run["head_repository"]["full_name"] == os.environ["GITHUB_REPOSITORY"])


def run_artifacts(run_id):
    return [artifact for page in api(f"runs/{run_id}/artifacts?per_page=100", paginated=True)
            for artifact in page["artifacts"] if not artifact["expired"]]


def artifact_identity(artifacts, name):
    matches = [artifact for artifact in artifacts if artifact["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"expected one live {name!r} artifact, found {len(matches)}")
    artifact = matches[0]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest") or ""):
        raise ValueError(f"missing or invalid digest for {name!r}")
    return {"id": artifact["id"], "digest": artifact["digest"]}


def receipt(run_id, sha, version, images):
    names = [f"orchestrator-{arch}" for arch in ARCHITECTURES]
    if images == "yes":
        names.append("images")
    artifacts = run_artifacts(run_id)
    return {"schema": 1, "run_id": run_id, "sha": sha, "version": version, "images": images,
            "artifacts": {name: artifact_identity(artifacts, name) for name in names}}


def find_tested_run(sha):
    runs = sorted(main_runs(head_sha=sha, status="success"), key=lambda run: run["run_number"], reverse=True)
    for run in runs:
        if run["head_sha"] == sha and run["status"] == "completed" and run["conclusion"] == "success":
            artifacts = run_artifacts(run["id"])
            if any(artifact["name"] == RECEIPT_NAME for artifact in artifacts):
                return run["id"], artifact_identity(artifacts, RECEIPT_NAME)["id"]
    raise ValueError(f"no retained, successful main build with tested artifacts for {sha}")


def verify_receipt(path, run_id, sha, version, images):
    recorded = json.loads(path.read_text(encoding="utf-8"))
    expected = receipt(run_id, sha, version, images)
    if recorded != expected:
        raise ValueError("tested artifact receipt differs from the requested commit, version or artifact digests")
    if not re.fullmatch(VERSION_PATTERN, version):
        raise ValueError("expected a versioned release tag")
    return ",".join(str(artifact["id"]) for artifact in expected["artifacts"].values())


def prune_main_artifacts(current_id):
    current = api(f"runs/{current_id}")
    if not is_main_build(current) or current["head_sha"] != os.environ["GITHUB_SHA"]:
        raise ValueError("artifact cleanup must run from the current main build")
    older_runs = sorted((run for run in main_runs(status="completed")
                         if run["run_number"] < current["run_number"] and run["status"] == "completed"),
                        key=lambda run: run["run_number"], reverse=True)
    kept_previous = False
    for run in older_runs:
        artifacts = run_artifacts(run["id"])
        if not kept_previous and run["conclusion"] == "success" and artifacts:
            kept_previous = True
            print(f"Keeping artifacts from previous successful main run {run['id']}")
            continue
        for artifact in artifacts:
            print(f"Removing Actions artifact {artifact['id']} from main run {run['id']}", flush=True)
            subprocess.run(["gh", "api", "--silent", "--method", "DELETE",
                            f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/artifacts/{artifact['id']}"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in ("record", "verify"):
        command = subcommands.add_parser(name)
        command.add_argument("run_id", type=int)
        command.add_argument("sha")
        command.add_argument("version")
        command.add_argument("images", choices=("yes", "no"))
        command.add_argument("path", type=Path)
    subcommands.add_parser("find").add_argument("sha")
    subcommands.add_parser("prune").add_argument("run_id", type=int)
    args = parser.parse_args()
    try:
        if args.command == "find":
            run_id, receipt_id = find_tested_run(args.sha)
            print(f"run-id={run_id}\nreceipt-id={receipt_id}")
        elif args.command == "record":
            value = receipt(args.run_id, args.sha, args.version, args.images)
            args.path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        elif args.command == "verify":
            ids = verify_receipt(args.path, args.run_id, args.sha, args.version, args.images)
            print(f"artifact-ids={ids}")
        else:
            prune_main_artifacts(args.run_id)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release artifacts: {error}\n")


if __name__ == "__main__":
    main()
