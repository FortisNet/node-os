#!/usr/bin/env python3
"""Add a signed node release to a release store folder and re-sign its list.

Run on the trusted signing machine, never on a node host:

    publish_release.py [options] STORE_FOLDER RELEASE_FOLDER PRIVATE_KEY

RELEASE_FOLDER is a signed node release: `fortis-node`, `manifest` and
`manifest.sig`. STORE_FOLDER is a local copy of the store; afterwards upload
it as it is to wherever the hosts read it from.

With `--layout tree` (the default), for any static HTTPS file host that
honours range requests:

    STORE/ARCH/index                        the release list
    STORE/ARCH/index.sig                    signature over the exact list bytes
    STORE/ARCH/releases/VERSION/manifest
    STORE/ARCH/releases/VERSION/manifest.sig
    STORE/ARCH/releases/VERSION/fortis-node

With `--layout flat`, for GitHub releases, where each folder is one release
(named by its tag) and its files are that release's assets:

    STORE/node-channel-CHANNEL/index-ARCH
    STORE/node-channel-CHANNEL/index-ARCH.sig
    STORE/VERSION/fortis-node-ARCH
    STORE/VERSION/fortis-node-ARCH.manifest
    STORE/VERSION/fortis-node-ARCH.manifest.sig

VERSION is the exact version in the signed manifest. ARCH is the processor
architecture the release was built for, taken from its manifest: `x86_64` or
`aarch64`. Each has its own list, and a host reads only its own, so publish
a version once per architecture.

The legacy list is written in format 2: besides the releases it names its channel
(`--channel`, default `stable`), the day it stops being valid
(`--expires-days`, default 30) and, for every release, the host interface
the release needs, read from its manifest (`host_interface`, 1 when the
manifest has none). Publish again before a list expires, even when there is
no new release: hosts refuse an expired list. `--format 1` writes the older
list, which has none of the three. A bounded release creates a separate
format 3 index with Node OS version bounds (index-v3 for a tree store,
index-v3-ARCH for a flat store). The legacy list only contains releases
without bounds. Both lists are refreshed when a versioned index exists.

The sequence grows with every publication. Hosts refuse a
list with a lower sequence than one they have accepted, so never restore an
old copy of this folder and publish from it: the sequence would repeat.
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import time

FILES = ('fortis-node', 'manifest', 'manifest.sig')
# Having these two channels is provisional and expected to change.
CHANNELS = ('stable', 'edge')
DAY_MS = 24 * 3600 * 1000


def read_index(path: Path, *, versioned=False):
    """Return the sequence and normalized entries of an existing list."""
    if not path.is_file():
        return 0, []
    lines = path.read_text().splitlines()
    header = {'format=1': 3, 'format=2': 5, 'format=3': 5}.get(lines[0] if lines else '')
    if (header is None or len(lines) < header or not lines[1].startswith('sequence=')
            or versioned != (lines[0] == 'format=3')):
        raise SystemExit(f'{path} is not a release list this tool understands')
    columns = {'format=1': 4, 'format=2': 5, 'format=3': 7}[lines[0]]
    entries = [line.split('\t') for line in lines[header:]]
    if any(len(entry) != columns for entry in entries):
        raise SystemExit(f'{path} has a malformed entry')
    if columns == 4:
        entries = [entry + ['1'] for entry in entries]
    if columns <= 5:
        entries = [entry + ['-', '-'] for entry in entries]
    return int(lines[1].split('=', 1)[1]), entries


def version_bound(value):
    if not re.fullmatch(r'(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}', value):
        raise SystemExit('the manifest has an invalid Node OS version bound')
    return tuple(map(int, value.split('.')))


def write_index(index, entries, sequence, stamp, channel, expires_days, key, index_format):
    text = f'format={index_format}\nsequence={sequence}\npublished_ms={stamp}\n'
    if index_format != 1:
        text += f'expires_ms={stamp + expires_days * DAY_MS}\nchannel={channel}\n'
    columns = {1: 4, 2: 5, 3: 7}[index_format]
    text += ''.join('\t'.join(entry[:columns]) + '\n' for entry in entries)
    if len(entries) > 1000 or len(text.encode()) > 256 * 1024:
        raise SystemExit('the list exceeds the host index limits')
    # Replacing the signature first can briefly produce a mismatch. A host
    # retries it and never sees an incorrect pair that verifies.
    pending = index.with_name(index.name + '.pending')
    pending.write_text(text)
    subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(key), '-out', str(index) + '.sig', str(pending)],
                   check=True)
    pending.replace(index)


def publish(store: Path, release: Path, key: Path, now_ms=None, *, channel='stable', expires_days=30,
            layout='tree', index_format=2) -> int:
    """Publish `release` into `store`; returns the new list sequence."""
    if channel not in CHANNELS or layout not in ('tree', 'flat') or index_format not in (1, 2):
        raise SystemExit('unknown channel, layout or list format')
    if not 1 <= expires_days <= 366:
        raise SystemExit('a list must expire in 1 to 366 days')
    for name in FILES:
        if not (release / name).is_file():
            raise SystemExit(f'{release} has no {name}: build and sign the release first')
    manifest = (release / 'manifest').read_bytes()
    fields = dict(line.split('=', 1) for line in manifest.decode().splitlines())
    version = fields['version']
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', version) or version in ('.', '..'):
        raise SystemExit('the manifest names an invalid version')
    architecture = fields.get('architecture')
    if architecture not in ('x86_64', 'aarch64'):
        raise SystemExit('the manifest names no known processor architecture')
    host_interface = fields.get('host_interface', '1')
    if not re.fullmatch(r'[1-9][0-9]{0,3}', host_interface) or int(host_interface) > 1000:
        raise SystemExit('the manifest names an invalid host interface')
    if index_format == 1 and host_interface != '1':
        raise SystemExit('a format 1 list cannot hold a release that needs a host interface other than 1')
    minimum = fields.get('min_node_os_version')
    maximum = fields.get('max_node_os_version')
    if (fields.get('format') == '3') != (minimum is not None) or (maximum is not None and minimum is None):
        raise SystemExit('Node OS version bounds require a format 3 manifest with a minimum')
    if minimum is not None:
        low = version_bound(minimum)
        if maximum is not None and version_bound(maximum) < low:
            raise SystemExit('the maximum Node OS version is below the minimum')
    binary = (release / 'fortis-node').read_bytes()
    if hashlib.sha256(binary).hexdigest() != fields['sha256'] or len(binary) != int(fields['bytes']):
        raise SystemExit('the executable does not match its manifest')
    if layout == 'tree':
        folder = store / architecture
        target, index = folder / 'releases' / version, folder / 'index'
        versioned_index = folder / 'index-v3'
        names = {name: name for name in FILES}
    else:
        folder = store / f'node-channel-{channel}'
        target, index = store / version, folder / f'index-{architecture}'
        versioned_index = folder / f'index-v3-{architecture}'
        names = {'fortis-node': f'fortis-node-{architecture}', 'manifest': f'fortis-node-{architecture}.manifest',
                 'manifest.sig': f'fortis-node-{architecture}.manifest.sig'}
    sequence, legacy = read_index(index)
    versioned_sequence, entries = read_index(versioned_index, versioned=True)
    use_versioned = versioned_sequence != 0 or minimum is not None
    if use_versioned and index_format == 1:
        raise SystemExit('a versioned channel cannot be published as a format 1 list')
    if versioned_sequence:
        projection = [entry for entry in entries if entry[5] == '-']
        if legacy != projection[:len(legacy)]:
            raise SystemExit('legacy and versioned indexes disagree on release history')
    else:
        entries = legacy
    entry = ['release', version, hashlib.sha256(manifest).hexdigest(), str(len(binary)), host_interface,
             minimum or '-', maximum or '-']
    existing = next((item for item in entries if item[1] == version), None)
    if existing is None:
        entries.append(entry)
    elif existing != entry:
        raise SystemExit('a listed version cannot be replaced with different content')
    if index_format == 1 and any(item[4] != '1' for item in entries):
        raise SystemExit('a format 1 list cannot hold a release that needs a host interface other than 1')
    folder.mkdir(parents=True, exist_ok=True)
    target.mkdir(parents=True, exist_ok=True)
    if all((target / names[name]).exists() for name in FILES):
        if any((target / names[name]).read_bytes() != (release / name).read_bytes() for name in FILES):
            raise SystemExit(f'{version} is already published with different content; a version is never replaced')
    else:
        for name in FILES:
            shutil.copyfile(release / name, target / names[name])
    sequence = max(sequence, versioned_sequence) + 1
    stamp = int(time.time() * 1000) if now_ms is None else now_ms
    if use_versioned:
        write_index(versioned_index, entries, sequence + 1, stamp, channel, expires_days, key, 3)
    write_index(index, [item for item in entries if item[5] == '-'], sequence,
                stamp, channel, expires_days, key, index_format)
    return sequence + int(use_versioned)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('store', type=Path, metavar='STORE_FOLDER')
    parser.add_argument('release', type=Path, metavar='RELEASE_FOLDER')
    parser.add_argument('key', type=Path, metavar='PRIVATE_KEY')
    parser.add_argument('--channel', choices=CHANNELS, default='stable',
                        help='the channel the list is for (default: stable)')
    parser.add_argument('--expires-days', type=int, default=30,
                        help='days until hosts refuse this list (default: 30)')
    parser.add_argument('--layout', choices=('tree', 'flat'), default='tree',
                        help='tree for a static file host, flat for GitHub releases (default: tree)')
    parser.add_argument('--format', type=int, choices=(1, 2), default=2, dest='index_format',
                        help='the list format to write (default: 2)')
    options = parser.parse_args()
    options.store.mkdir(parents=True, exist_ok=True)
    sequence = publish(options.store, options.release, options.key, channel=options.channel,
                       expires_days=options.expires_days, layout=options.layout, index_format=options.index_format)
    print(f'Published; list sequence {sequence}. Upload {options.store} to the release store as it is.')


if __name__ == '__main__':
    main()
