"""Stage and verify local Node OS test images. No registry access, signing or publication."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True).strip()


def stage(directory, arch, image):
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', image):
        raise ValueError('Expected full local image ID')
    info = json.loads(docker('image', 'inspect', image))[0]
    if (info['Id'], info['Os'], info['Architecture']) != (image, 'linux', arch):
        raise ValueError(f'Expected linux/{arch} image')
    if info['Config']['Labels'].get('io.fortisnet.purpose') != 'node-os-ci':
        raise ValueError('Expected a dedicated Node OS CI image')
    prefix = f'fortis-node-os-ci-{arch}'
    inventory = docker('run', '--pull=never', '--platform', f'linux/{arch}', '--rm', '--network=none', '--read-only',
                       '--cap-drop=ALL', image, 'dpkg-query', '-W')
    (directory / f'{prefix}.tsv').write_text(inventory + '\n')
    name = f'{prefix}.tar.zst'
    archive = directory / name
    # Docker's classic and containerd stores can expose different IDs.
    # Use a unique tag in the signed bytes to resolve the imported image.
    tag = f'fortis-node-os-ci-{arch}:{image[7:]}'
    docker('tag', image, tag)
    with subprocess.Popen(['docker', 'save', tag], stdout=subprocess.PIPE) as save:
        subprocess.run(['zstd', '-q', '-T2', '-3', '-o', archive], stdin=save.stdout, check=True)
        if save.wait():
            raise RuntimeError('docker save failed')
    subprocess.run(['zstd', '-qt', archive], check=True)
    return {'archive': name, 'tag': tag, 'inventory': digest(directory / f'{prefix}.tsv'), 'sha256': digest(archive), 'id': image, 'bytes': archive.stat().st_size}


def main(destination, amd64, arm64):
    target = Path(destination).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise FileExistsError(target)
    with tempfile.TemporaryDirectory(dir=target.parent) as temporary:
        staged = Path(temporary) / 'images'
        staged.mkdir()
        images = {arch: stage(staged, arch, image)
                  for arch, image in [('amd64', amd64), ('arm64', arm64)]}
        inputs = {name: digest(ROOT / name)
                  for name in ['tools/Dockerfile.ci', 'image/libaegis/check.c']}
        metadata = {'schema': 1, 'purpose': 'node-os-ci', 'images': images, 'inputs': inputs}
        (staged / 'manifest.json').write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n')
        checks = ''.join(f'{digest(p)}  {p.name}\n' for p in sorted(staged.iterdir()))
        (staged / 'SHA256SUMS').write_text(checks)
        staged.rename(target)


def verify(directory, arch, pin):
    directory = Path(directory)
    manifest = directory / 'manifest.json'
    if arch not in ('amd64', 'arm64') or digest(manifest) != pin:
        raise ValueError('Unexpected architecture or manifest digest')
    subprocess.run(['openssl', 'dgst', '-sha256', '-verify', ROOT / 'image/release-public.pem',
                    '-signature', directory / 'manifest.json.sig', manifest],
                   check=True, stdout=sys.stderr)
    metadata = json.loads(manifest.read_bytes())
    if metadata['purpose'] != 'node-os-ci' or metadata['schema'] != 1:
        raise ValueError('Wrong manifest type')
    for name in ('tools/Dockerfile.ci', 'image/libaegis/check.c'):
        if digest(ROOT / name) != metadata['inputs'][name]:
            raise ValueError(f'Unexpected builder input {name}')
    entry = metadata['images'][arch]
    expected = f'fortis-node-os-ci-{arch}'
    archive = directory / f'{expected}.tar.zst'
    if (entry['archive'] != archive.name or archive.stat().st_size != entry['bytes']
            or digest(archive) != entry['sha256']
            or not re.fullmatch(r'sha256:[a-f0-9]{64}', entry['id'])
            or entry['tag'] != f"{expected}:{entry['id'][7:]}"):
        raise ValueError('Invalid CI archive')
    # The signature authenticates the entire compressed export, including its tag.
    with subprocess.Popen(['zstd', '-dc', archive], stdout=subprocess.PIPE) as stream:
        subprocess.run(['docker', 'load'], stdin=stream.stdout, stdout=sys.stderr, check=True)
        if stream.wait():
            raise RuntimeError('Cannot decompress CI archive')
    info = json.loads(docker('image', 'inspect', entry['tag']))[0]
    if (info['Os'] != 'linux' or info['Architecture'] != arch
            or info['Config']['Labels'].get('io.fortisnet.purpose') != 'node-os-ci'
            or not re.fullmatch(r'sha256:[a-f0-9]{64}', info['Id'])):
        raise ValueError('Unexpected imported CI image')
    return info['Id']


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--verify':
        print(verify(*sys.argv[2:]))
    elif len(sys.argv) == 4:
        main(*sys.argv[1:])
    else:
        sys.exit('Usage: stage_ci_images.py NEW_DIRECTORY AMD64_ID ARM64_ID'
                 ' or --verify DIRECTORY ARCH MANIFEST_SHA256')
