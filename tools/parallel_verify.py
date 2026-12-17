"""Bind independent verification reports to one native Actions checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify


def identity():
    sha = os.environ['GITHUB_SHA']
    run = os.environ['GITHUB_RUN_ID']
    machine = platform.machine()
    if (not re.fullmatch('[0-9a-f]{40}', sha) or not run.isdecimal()
            or machine not in ('aarch64', 'x86_64')
            or sha != subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()):
        raise ValueError('Expected a native checkout of the workflow commit')
    return {'sha': sha, 'run': run, 'architecture': machine}


def record(stage):
    report = json.loads(verify.REPORT.read_text())
    tag, _ = verify.gate_image_names(verify.HERE / 'tools/Dockerfile.verify')
    image = json.loads(subprocess.check_output(['docker', 'image', 'inspect', tag]))[0]
    layers = image['RootFS']['Layers']
    if not layers or set(report['stages']) != {stage}:
        raise ValueError('Expected one stage and a local gate image')
    report['workflow'] = identity()
    report['gate_layers'] = hashlib.sha256(json.dumps(layers).encode()).hexdigest()
    verify.REPORT.write_text(json.dumps(report, indent=2) + '\n')


def combine(reports, workflow, hashes):
    if set(reports) != set(verify.STAGES):
        raise ValueError('Expected one artifact per stage')
    first = reports[verify.STAGES[0]]
    stages = {}
    for name in verify.STAGES:
        report = reports[name]
        if (report['workflow'] != workflow or report['complete'] is not False
                or report['inputs_unchanged'] is not True or report['input_sha256'] != hashes
                or not report['tool_versions'] or report['tool_versions'] != first['tool_versions']
                or not re.fullmatch('[a-f0-9]{64}', report['gate_layers'])
                or report['gate_layers'] != first['gate_layers']
                or set(report['stages']) != {name}):
            raise ValueError(f'Inconsistent verification evidence for {name}')
        result = report['stages'][name]
        if type(result['returncode']) is not int or result['returncode'] != 0:
            raise ValueError(f'Failed stage {name}')
        stages[name] = result
    combined = dict(first, complete=True, stages=stages,
                    started_at=min(r['started_at'] for r in reports.values()))
    if not verify.passing(combined, hashes):
        raise ValueError('Aggregate did not pass the release gate')
    return combined


def aggregate(directory):
    verify.REPORT.unlink(missing_ok=True)
    prefix = f'stage-{platform.machine()}-'
    reports = {}
    for folder in directory.iterdir():
        if not folder.name.startswith(prefix):
            raise ValueError(f'Unexpected report directory {folder}')
        name = folder.name[len(prefix):]
        reports[name] = json.loads((folder / 'report.json').read_text())
    result = combine(reports, identity(), verify.input_hashes())
    verify.OUTPUT.mkdir(exist_ok=True)
    verify.REPORT.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record', choices=verify.STAGES)
    mode.add_argument('--aggregate', type=Path)
    args = parser.parse_args()
    if args.record:
        record(args.record)
    else:
        aggregate(args.aggregate)
