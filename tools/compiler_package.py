"""Offline authentication and local import of pinned Fortis compiler exports."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROFILES = {'source': '15.1.0', 'release': '15.2.0'}
TARGETS = {'amd64': 'x86_64-linux-musl', 'arm64': 'aarch64-linux-musl'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inputs(profile):
    catalog = json.loads((ROOT / 'image/sources.json').read_text())['sources']
    names = {'binutils', 'linux', 'musl', 'musl-cross-make', 'fortify-headers',
             'gcc-release' if profile == 'release' else 'gcc'}
    sources = {e['name']: [e['version'], e['sha256']] for e in catalog if e['name'] in names}
    if set(sources) != names:
        raise ValueError('Incomplete compiler source catalog')
    result = {'sources': sources, 'recipe': digest(ROOT / 'tools/Dockerfile.musl')}
    if profile == 'source':
        result['bootstrap'] = digest(ROOT / 'tools/ci-images.conf')
    return result


def metadata(directory, profile, arch, commit):
    prefix = f'{profile}-{arch}'
    archive = directory / f'{prefix}.tar.zst'
    return dict(profile=profile, arch=arch, gcc=PROFILES[profile], target=TARGETS[arch],
                inputs=inputs(profile), tag=f'fortis-musl-{prefix}:{commit}',
                archive=archive.name, bytes=archive.stat().st_size, sha256=digest(archive),
                inventory=digest(directory / f'{prefix}.tsv'))


def prepare(directory, commit, run):
    if not re.fullmatch('[a-f0-9]{40}', commit) or not run.isdecimal():
        raise ValueError('Invalid qualification build identity')
    images = {f'{p}-{a}': metadata(directory, p, a, commit) for p in PROFILES for a in TARGETS}
    manifest = dict(schema=1, purpose='node-os-musl-compilers', commit=commit,
                    qualification_run=run, images=images)
    with (directory / 'manifest.json').open('x') as output:
        output.write(json.dumps(manifest, sort_keys=True, indent=2) + '\n')


def validate(directory, profile, arch, pin):
    path = directory / 'manifest.json'
    if not re.fullmatch('[0-9a-f]{64}', pin) or digest(path) != pin:
        raise ValueError('Wrong compiler manifest digest')
    subprocess.run(['openssl', 'dgst', '-sha256', '-verify', ROOT / 'image/release-public.pem',
                    '-signature', directory / 'manifest.json.sig', path],
                   check=True, stdout=sys.stderr)
    manifest = json.loads(path.read_bytes())
    if (manifest['purpose'] != 'node-os-musl-compilers' or manifest['schema'] != 1
            or not re.fullmatch('[a-f0-9]{40}', manifest['commit'])
            or set(manifest['images']) != {f'{p}-{a}' for p in PROFILES for a in TARGETS}):
        raise ValueError('Not a complete compiler set')
    entry = manifest['images'][f'{profile}-{arch}']
    if entry != metadata(directory, profile, arch, manifest['commit']):
        raise ValueError('Compiler package or recipe differs from signed inputs')
    return entry


def load(directory, entry):
    with subprocess.Popen(['zstd', '-dc', directory / entry['archive']], stdout=subprocess.PIPE) as stream:
        subprocess.run(['docker', 'load'], stdin=stream.stdout, stdout=sys.stderr, check=True)
        if stream.wait():
            raise RuntimeError('Invalid zstd export')
    info = json.loads(subprocess.check_output(['docker', 'image', 'inspect', entry['tag']]))[0]
    if (info['Os'] != 'linux' or info['Architecture'] != entry['arch']
            or not re.fullmatch('sha256:[a-f0-9]{64}', info['Id'])):
        raise ValueError('Wrong compiler platform')
    report = subprocess.check_output(['docker', 'run', '--pull=never', '--rm', '--network=none',
                                      '--platform', 'linux/' + entry['arch'],
                                      '--read-only', '--cap-drop=ALL', info['Id'], 'sh', '-ec',
                                      'gcc -dumpmachine; gcc -dumpfullversion; g++ -dumpfullversion; dpkg-query -W'])
    target, gcc, gxx, inventory = report.split(b'\n', 3)
    if ([target.decode(), gcc.decode(), gxx.decode()] != [entry['target'], entry['gcc'], entry['gcc']]
            or hashlib.sha256(inventory).hexdigest() != entry['inventory']):
        raise ValueError('Imported compiler failed its version or inventory check')
    return info['Id']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--prepare', nargs=2, metavar=('COMMIT', 'RUN'))
    action.add_argument('--load', nargs=3, metavar=('PROFILE', 'ARCH', 'MANIFEST_SHA256'))
    args = parser.parse_args()
    if args.prepare:
        prepare(args.directory, *args.prepare)
    else:
        profile, arch, pin = args.load
        if profile not in PROFILES or arch not in TARGETS:
            parser.error('Unsupported profile or CPU')
        print(load(args.directory, validate(args.directory, profile, arch, pin)))


if __name__ == '__main__':
    main()
