"""Pin kernel inputs from a reviewed FortisWire commit. Normal builds use no Git or network."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ci_build import FORTISWIRE, ROOT, fortiswire_digest, verify_fortiswire_pin


def snapshot(repo, revision):
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('expected a full FortisWire commit ID')
    return {name: subprocess.check_output(
        ['git', '--no-replace-objects', '-C', repo, 'cat-file', 'blob', f'{revision}:kernel/{name}'])
        for name in FORTISWIRE}


def verify(root, repo=None):
    revision = verify_fortiswire_pin(root)
    directory = root / 'image/kernel/fortiswire'
    if repo:
        for name, data in snapshot(repo, revision).items():
            if data != (directory/name).read_bytes():
                raise ValueError(f'{name} differs from FortisNet/fortiswire at {revision}')
    return revision


def update(root, repo, revision):
    directory = root / 'image/kernel/fortiswire'
    if (directory / 'source.lock').exists():
        verify(root)
    sources = snapshot(repo, revision)
    for name, data in sources.items():
        (directory/name).write_bytes(data)
    pin = f'FortisNet/fortiswire {revision}\nsha256 {fortiswire_digest(root)}\n'
    (directory / 'source.lock').write_text(pin, encoding='ascii')
    verify(root, repo)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--compare', type=Path, metavar='CHECKOUT')
    mode.add_argument('--update', nargs=2, metavar=('CHECKOUT', 'COMMIT'))
    args = parser.parse_args()
    if args.update:
        update(ROOT, *args.update)
    print('Verified FortisNet/fortiswire', verify(ROOT, args.compare))
