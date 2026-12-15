#!/usr/bin/env python3
"""Choose PR image checks and identify and verify reusable kernel outputs."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

if __package__:
    from .fetch_sources import load_sources
else:
    from fetch_sources import load_sources

ROOT = Path(__file__).resolve().parents[1]
CHECKS_ONLY_DIRECTORIES = (b'docs/', b'tests/')
CHECKS_ONLY_FILES = {
    b'CHANGELOG.md', b'CLOUD_PROVIDERS_REQUIREMENTS.md', b'CODE_OF_CONDUCT.md',
    b'CONTRIBUTING.md', b'GOVERNANCE.md', b'OPERATING_SYSTEM.md', b'README.md', b'SECURITY.md',
}
FORTISWIRE = ('Makefile', 'crypto.c', 'crypto.h', 'driver.c', 'gateway.h', 'upstream.h')
KERNEL_RECIPES = (
    *(f'image/kernel/fortiswire/{name}' for name in FORTISWIRE),
    'image/kernel/fortiswire/source.lock', 'tools/fortiswire/vendor.py',
    'image/kernel/Dockerfile', 'image/kernel/build-kernel.sh',
    'image/kernel/compile-x86.sh', 'image/kernel/config.x86_64', 'image/kernel/forbidden.why',
    'image/kernel/hardware.why', 'image/kernel/required.why', 'tools/kernel_config.py', 'tools/fetch_sources.py',
)
KERNEL_FILES = ('bzImage', 'kernel.release', 'kernel.provenance')
HEX = r'[0-9a-f]{64}'


def needs_pr_images(changed):
    return any(path not in CHECKS_ONLY_FILES and not path.startswith(CHECKS_ONLY_DIRECTORIES)
               for path in changed)


def pr_images():
    # The Actions pull_request checkout is the proposed merge. Its first
    # parent is the actual base of that merge, even if the event is older.
    merge = subprocess.run(
        ['git', 'rev-parse', '--verify', '--quiet', 'HEAD^2'], cwd=ROOT,
        capture_output=True, check=False,
    )
    if merge.returncode:
        return True
    changed = subprocess.check_output(
        ['git', 'diff', '--name-only', '--no-renames', '-z', 'HEAD^1', 'HEAD', '--'], cwd=ROOT,
    )
    return needs_pr_images(changed.rstrip(b'\0').split(b'\0')) if changed else False


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def fortiswire_digest(root):
    directory = root / 'image/kernel/fortiswire'
    manifest = ''.join(f'{digest(directory/name)}  {name}\n' for name in FORTISWIRE)
    return hashlib.sha256(manifest.encode('ascii')).hexdigest()


def verify_fortiswire_pin(root):
    directory = root / 'image/kernel/fortiswire'
    pin = directory / 'source.lock'
    if pin.is_symlink():
        raise ValueError('invalid FortisWire source pin')
    lock = pin.read_text('ascii')
    match = re.fullmatch(r'FortisNet/fortiswire ([0-9a-f]{40})\nsha256 ([0-9a-f]{64})\n', lock)
    if not match or directory.is_symlink() or any((directory/name).is_symlink() for name in FORTISWIRE):
        raise ValueError('invalid FortisWire source pin or symlink')
    revision, digest = match.groups()
    if fortiswire_digest(root) != digest:
        raise ValueError('FortisWire kernel sources differ from source.lock')
    return revision


def kernel_source(root):
    return load_sources(root / 'image/sources.json')['linux']['sha256']


# Pinned from main build 49468262931. The cache key includes the sorted
# toolchain inventory. Pin the independently downloaded artifact manifest
# too, so even a self-consistent substitution in the cache is rejected.
BASELINE_INPUTS = 'f1a386d8b0e643eff533cde5ad443703652542f2a36abf07abfe0ee2fa7df95b'
BASELINE_KEY = 'fb0f0f3b138a9baab9dccd5e46bf5ca5d99edc1d9223c26e52a4ae3c330b8c35'
BASELINE_MANIFEST = '8565314d15e62cb836e4ae0c205ad105d5d1c90ec073120a0fa9916a594492da'


def baseline_key(root):
    inputs = [kernel_source(root), *[digest(root / name) for name in KERNEL_RECIPES]]
    if hashlib.sha256(json.dumps(inputs).encode()).hexdigest() != BASELINE_INPUTS:
        raise ValueError('kernel inputs require a new toolchain build')
    return BASELINE_KEY


def kernel_key(root, inventory):
    packages = sorted(inventory.read_bytes().splitlines())
    if not packages:
        raise ValueError('empty kernel toolchain package inventory')
    inputs = {
        'linux': kernel_source(root),
        'recipes': {name: digest(root / name) for name in KERNEL_RECIPES},
        'packages': hashlib.sha256(b'\n'.join(packages)).hexdigest(),
    }
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()


def verify_kernel(root, directory, *, baseline=False):
    expected = {*KERNEL_FILES, 'SHA256SUMS'}
    if (directory.is_symlink() or {path.name for path in directory.iterdir()} != expected
            or any(path.is_symlink() or not path.is_file() for path in directory.iterdir())):
        raise ValueError('unexpected kernel artifact layout')

    checksums = ''.join(f'{digest(directory / name)}  {name}\n' for name in KERNEL_FILES)
    if (directory / 'SHA256SUMS').read_text(encoding='ascii') != checksums:
        raise ValueError('kernel artifact checksums differ')

    if baseline:
        baseline_key(root)
        if digest(directory / 'SHA256SUMS') != BASELINE_MANIFEST:
            raise ValueError('kernel differs from verified main baseline')

    release = (directory / 'kernel.release').read_text(encoding='ascii')
    if not re.fullmatch(r'[A-Za-z0-9._+-]{1,128}\n', release):
        raise ValueError('invalid kernel release')

    config = digest(root / 'image/kernel/config.x86_64')
    provenance = (directory / 'kernel.provenance').read_text(encoding='ascii')
    if not re.fullmatch(
        f'toolchain=sha256:{HEX}\nsource_sha256={kernel_source(root)}\nconfig_sha256={config}\nfortiswire_sha256={fortiswire_digest(root)}\n',
        provenance,
    ):
        raise ValueError('kernel artifact provenance differs from the pinned source or configuration')
    verify_fortiswire_pin(root)
    return release.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('pr-images')
    commands.add_parser('baseline-key')
    key = commands.add_parser('kernel-key')
    key.add_argument('inventory', type=Path)
    verify = commands.add_parser('verify-kernel')
    verify.add_argument('directory', type=Path)
    verify.add_argument('--baseline', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'pr-images':
            print('yes' if pr_images() else 'no')
        elif args.command == 'baseline-key':
            print(baseline_key(ROOT))
        elif args.command == 'kernel-key':
            print(kernel_key(ROOT, args.inventory))
        else:
            print(verify_kernel(ROOT, args.directory, baseline=args.baseline))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'ci build: {error}\n')


if __name__ == '__main__':
    main()
