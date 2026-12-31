#!/usr/bin/env python3
"""The gate: `make verify`.

It takes a small toolchain image (tools/Dockerfile.verify), mounts this
repository into it with the network switched off, and runs:

  clang      build with Clang and libc++, then every test
  gcc        build with GCC, then every test
  sanitizers build with AddressSanitizer and UndefinedBehaviorSanitizer, run
             every test under them, then fuzz the parsers for a minute
  analyzer   the Clang Static Analyzer on every source file
  lint       clang-tidy on every source file, clang-format on all but lib/
  cppcheck   cppcheck on every source file
  python     pyflakes on every Python file

The result is build-verify/report.json: one return code per stage, the hash
of every input file, and whether any of them changed while the gate ran. A
release of the orchestrator is built only from a tree whose report is
complete, passing and still matches (see `--check-inputs`).

The toolchain image is named after the hash of its recipe. One that is
already on this machine is used as it is. Otherwise the published copy is
pulled from ghcr.io (the "Gate image" workflow builds it whenever the recipe
changes), and only when there is none, or it cannot be had, is the image
built here, which downloads Ubuntu packages. FORTIS_VERIFY_BUILD_IMAGE=1
always builds it here.

  verify.py                 run every stage
  verify.py --stage NAME    run one stage; the report is then not complete
  verify.py --check-inputs  exit 0 only if the report passes and matches
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
OUTPUT = HERE / 'build-verify'
REPORT = OUTPUT / 'report.json'
STAGES = ('clang', 'gcc', 'sanitizers', 'analyzer', 'lint', 'cppcheck', 'python')
# Tries to build the gate's own image, and the wait between them.
GATE_IMAGE_BUILDS = 3
GATE_IMAGE_WAIT_SECONDS = 60
# Where the "Gate image" workflow publishes that image, one tag for each
# recipe and processor architecture.
GATE_IMAGE_PUBLISHED = 'ghcr.io/fortisnet/node-os-verify'
# A download that has stalled is given up after this long, not waited for:
# a mirror that stops answering once held a run for its whole hour.
GATE_IMAGE_PULL_SECONDS = 300
GATE_IMAGE_BUILD_SECONDS = 900
SKIPPED = {'.git', 'build', 'build-verify', 'build-release', 'dist', '__pycache__', '.DS_Store'}
COMPILERS = {'clang': ('clang-18', 'clang++-18', ' -stdlib=libc++'), 'gcc': ('gcc-13', 'g++-13', ''),
             # With the GNU standard library: the fuzzing runtime Ubuntu ships is built for it.
             'sanitizers': ('clang-18', 'clang++-18', ' -gline-tables-only -fno-omit-frame-pointer'
                            ' -fsanitize=address,undefined,fuzzer-no-link -fno-sanitize-recover=all')}
# A finding stops the program that has it, so the test that ran it fails.
SANITIZER_OPTIONS = {'ASAN_OPTIONS': 'abort_on_error=1:detect_leaks=1',
                     'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'}
# The copies in lib/ keep the formatting of the node they came from; everything
# else follows .clang-format.
FORMATTED = ('orchestrator', 'sandbox', 'tests', 'keys', 'keys/client')


def input_hashes():
    """Every file that can change what this gate builds or checks."""
    hashes = {}
    for path in sorted(HERE.rglob('*')):
        relative = path.relative_to(HERE)
        if not path.is_file() or SKIPPED & set(relative.parts):
            continue
        if relative.parts[0] == '.deps' and not path.name.endswith(('.tar.bz2', '.tar.gz')):
            continue
        hashes[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def passing(report, hashes):
    stages = report.get('stages', {})
    return bool(report.get('complete') and report.get('inputs_unchanged') and set(stages) == set(STAGES)
                and not any(stage['returncode'] for stage in stages.values())
                and report.get('input_sha256') == hashes)


def run(command, log, **options):
    print('$ ' + ' '.join(shlex.quote(str(word)) for word in command), flush=True)
    with log.open('a') as output:
        output.write('$ ' + ' '.join(map(str, command)) + '\n')
        output.flush()
        code = subprocess.run([str(word) for word in command], cwd=HERE, stdout=output,
                              stderr=subprocess.STDOUT, **options).returncode
    if code:
        print(''.join(log.read_text(errors='replace').splitlines(keepends=True)[-40:]), flush=True)
    return code


def make(compiler, *targets):
    cc, cxx, extra = COMPILERS[compiler]
    flags = subprocess.check_output(['make', '-s', 'print-default-flags'], cwd=HERE, text=True).strip()
    if compiler == 'sanitizers':
        flags = flags.replace('-O2', '-O1')
    return ['make', f'-j{os.cpu_count() or 2}', f'BUILD=build-verify/{compiler}', f'CC={cc}', f'CXX={cxx}',
            f'CXXFLAGS={flags}{extra}', *targets]


def sources():
    return subprocess.check_output(['make', '-s', 'print-sources'], cwd=HERE, text=True).split()


def compile_flags():
    """Flags of the Clang build, whose Mbed TLS headers the checkers read."""
    line = subprocess.check_output(make('clang', '-s', 'print-flags'), cwd=HERE, text=True)
    return [flag for flag in shlex.split(line) if flag != '-Werror']


def each(names, one, log):
    """Run `one(name)` -> (return code, output) for every name, in parallel."""
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 2) as pool, log.open('a') as output:
        for name, (code, text) in zip(names, pool.map(one, names)):
            output.write(f'== {name}: {code}\n{text}\n')
            if code:
                failed += 1
                print(f'{name}\n{text[-3000:]}', flush=True)
    return failed


# Cache only isolated test dependencies and relocatable objects. Every binary
# is linked again and every test runs. Release builds use a separate clean tree.
CACHE = OUTPUT / 'reuse'
TLS_FILES = ('mbedtls-*/include/**/*', 'mbedtls-*/library/lib*.a',
             'openssl-*/include/**/*', 'openssl-*-build/lib*.a')
OBJECT_FILES = ('orchestrator/*.o', 'sandbox/*.o', 'keys/**/*.o', 'lib/*.o',
                'tests/*.o', 'third_party/crypto/**/*.o', 'third_party/fortisauth/src/*.o')


def cache_identity(name, inputs):
    libraries = {k: v for k, v in inputs.items() if k.startswith(('.deps/', 'tools/fetch-'))
                 or k in ('Makefile', 'verify.py', 'image/sources.json', 'image/openssl/CVE-2026-120664.patch',
                           'lib/fortis_mbedtls_config.h')}
    code = {k: v for k, v in inputs.items() if k.startswith(
        ('orchestrator/', 'sandbox/', 'lib/', 'keys/', 'tests/', 'third_party/', 'assets/', 'tools/embed_page.py'))}
    return {'image': os.environ['VERIFY_IMAGE_ID'], 'cpu': platform.machine(), 'mode': name,
            'tls': libraries, 'sources': hashlib.sha256(json.dumps(code, sort_keys=True).encode()).hexdigest()}


def cache_files(root, patterns):
    return {file.relative_to(root).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
            for pattern in patterns for file in root.glob(pattern) if file.is_file() and not file.is_symlink()}


def copy_files(source, destination, files):
    for relative in files:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / relative, target)


def restore_cache(name, identity):
    manifest = CACHE / 'manifest.json'
    if not manifest.is_file():
        return
    try:
        saved = json.loads(manifest.read_text())
    except (ValueError, OSError):
        return
    if not isinstance(saved, dict) or any(saved.get(k) != v for k, v in identity.items() if k != 'sources'):
        return
    tls = cache_files(CACHE, TLS_FILES)
    if not tls or saved.get('libraries') != tls:
        return
    root = OUTPUT / name
    subprocess.run(make(name, 'verification-stamps'), cwd=HERE, check=True)
    copy_files(CACHE, root, tls)
    for stamp in ('mbedtls-3.6.7/.built', 'openssl-3.5.10-build/.configured', 'openssl-3.5.10-build/.built'):
        (root / stamp).touch()
    print('Reused verified TLS dependencies', flush=True)
    objects = cache_files(CACHE, OBJECT_FILES)
    if saved.get('sources') == identity['sources'] and saved.get('objects') == objects:
        copy_files(CACHE, root, objects)
        print(f'Reused {len(objects)} matching objects', flush=True)


def save_cache(name, identity):
    if CACHE.exists():
        shutil.rmtree(CACHE)
    root = OUTPUT / name
    tls, objects = cache_files(root, TLS_FILES), cache_files(root, OBJECT_FILES)
    copy_files(root, CACHE, {**tls, **objects})
    (CACHE / 'manifest.json').write_text(json.dumps(dict(identity, libraries=tls, objects=objects)))


def stage(name, log):
    if name in COMPILERS:
        environment = os.environ.copy()
        binaries = ['verification-binaries']
        tasks = [binaries, ['test']]
        if name == 'sanitizers':
            environment.update(SANITIZER_OPTIONS)
            binaries.append('build-verify/sanitizers/parser_fuzz')
            # Keep the fuzzer separate from tests that time process starts.
            tasks.append(['fuzz'])
        for targets in tasks:
            start = time.monotonic()
            result = run(make(name, *targets), log, env=environment)
            print(f'{name} {targets[0]}: {time.monotonic() - start:.1f}s', flush=True)
            if result:
                return result
        return 0
    if name == 'python':
        files = sorted(str(path.relative_to(HERE)) for path in HERE.rglob('*.py')
                       if not SKIPPED & set(path.relative_to(HERE).parts))
        return run(['pyflakes3', *files], log)
    # The checkers read the TLS headers and the generated page shell of
    # the Clang build tree.
    if run(make('clang', 'build-verify/clang/mbedtls-3.6.7/.built', 'verification-headers',
                'build-verify/clang/generated/page_shell.inc'), log):
        return 1
    flags, files = compile_flags(), sources()
    if name == 'analyzer':
        def analyze(source):
            result = subprocess.run(['clang++-18', '--analyze', '-Xanalyzer', '-analyzer-output=text', *flags,
                                     source, '-o', '/dev/null'], cwd=HERE, capture_output=True, text=True,
                                    errors='replace')
            text = result.stdout + result.stderr
            return (result.returncode or int('warning:' in text)), text
        return int(bool(each(files, analyze, log)))
    if name == 'lint':
        def tidy(source):
            result = subprocess.run(['clang-tidy-18', '--quiet', '--warnings-as-errors=*', source, '--', *flags],
                                    cwd=HERE, capture_output=True, text=True, errors='replace')
            text = result.stdout + result.stderr
            return (result.returncode or int(' warning: ' in text or ' error: ' in text)), text
        failed = each(files, tidy, log)
        own = sorted(str(path.relative_to(HERE)) for directory in FORMATTED
                     for path in (HERE / directory).glob('*') if path.suffix in ('.cpp', '.h'))
        failed += run(['clang-format-18', '--style=file', '--dry-run', '--Werror', *own], log)
        return int(bool(failed))
    includes = [flag for flag in flags if flag.startswith(('-I', '-D'))]
    cache = OUTPUT / 'cppcheck-cache'
    cache.mkdir(exist_ok=True)
    return run(['cppcheck', '--enable=warning,performance,portability', '--inline-suppr', '--error-exitcode=1',
                '--std=c++23', '--platform=unix64', '--language=c++', '-D__EXCEPTIONS=1',
                '-D__cpp_exceptions=199711L', '--suppress=*:*/mbedtls-3.6.7/*',
                '--suppress=*:*/openssl-3.5.10*/*',
                '--suppress=assertWithSideEffect:tests/*', '--suppress=missingIncludeSystem',
                f'--cppcheck-build-dir={cache}', '--template=gcc', f'-j{os.cpu_count() or 2}',
                *includes, *files], log)


def inside(selected):
    OUTPUT.mkdir(exist_ok=True)
    logs = OUTPUT / 'logs'
    logs.mkdir(exist_ok=True)
    before = input_hashes()
    report = {'started_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
              'complete': False, 'stages': {}, 'input_sha256': before,
              'tool_versions': {tool: subprocess.run([tool, '--version'], capture_output=True, text=True)
                                .stdout.splitlines()[0]
                                for tool in ('clang-18', 'gcc-13', 'clang-tidy-18', 'cppcheck', 'pyflakes3')}}
    for name in selected:
        log = logs / f'{name}.log'
        log.unlink(missing_ok=True)
        started = time.monotonic()
        reuse = name in COMPILERS and os.environ.get('VERIFY_IMAGE_ID')
        if reuse:
            identity = cache_identity(name, before)
            restore_cache(name, identity)
        code = stage(name, log)
        if reuse and not code:
            save_cache(name, identity)
        report['stages'][name] = {'returncode': code, 'seconds': round(time.monotonic() - started, 2)}
        print(f'verify: {name}: {"PASS" if code == 0 else "FAIL"}', flush=True)
    report['inputs_unchanged'] = input_hashes() == before
    report['complete'] = tuple(selected) == STAGES
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    if not report['inputs_unchanged']:
        print('verify: an input file changed while the gate ran; the report does not count', flush=True)
    return 0 if report['inputs_unchanged'] and not any(s['returncode'] for s in report['stages'].values()) else 1


def gate_image_names(recipe):
    """The image's name on this machine, and the name it is published under."""
    version = hashlib.sha256(recipe.read_bytes()).hexdigest()[:12]
    architecture = {'arm64': 'aarch64', 'amd64': 'x86_64'}.get(platform.machine().lower(), platform.machine().lower())
    return f'fortis-node-os-verify:{version}', f'{GATE_IMAGE_PUBLISHED}:{version}-{architecture}'


def finished(command, seconds, **options):
    """Whether the command ended with success within the time it was given."""
    try:
        return subprocess.run(command, timeout=seconds, **options).returncode == 0
    except subprocess.TimeoutExpired:
        print(f'verify: gave up on `{" ".join(command[:2])}` after {seconds} seconds', flush=True)
        return False


def pull_gate_image(tag, published):
    """Take the published image instead of building one. False if it cannot be had."""
    if not finished(['docker', 'pull', published], GATE_IMAGE_PULL_SECONDS):
        print('verify: no published gate image for this recipe; building it here', flush=True)
        return False
    return finished(['docker', 'tag', published, tag], 60)


def build_gate_image(recipe, tag):
    # The build downloads Ubuntu packages. A mirror that does not answer fails
    # the whole step and leaves nothing cached, so a later try starts clean.
    for attempt in range(1, GATE_IMAGE_BUILDS + 1):
        if finished(['docker', 'build', '-t', tag, '-'], GATE_IMAGE_BUILD_SECONDS, input=recipe.read_bytes()):
            return
        if attempt < GATE_IMAGE_BUILDS:
            print(f'verify: the gate image did not build (try {attempt} of {GATE_IMAGE_BUILDS}); '
                  f'trying again in {GATE_IMAGE_WAIT_SECONDS} seconds', flush=True)
            time.sleep(GATE_IMAGE_WAIT_SECONDS)
    sys.exit(f'verify: the gate image did not build in {GATE_IMAGE_BUILDS} tries')


def outside(arguments):
    recipe = HERE / 'tools/Dockerfile.verify'
    tag, published = gate_image_names(recipe)
    if subprocess.run(['docker', 'image', 'inspect', tag], capture_output=True).returncode:
        if os.environ.get('FORTIS_VERIFY_BUILD_IMAGE') == '1' or not pull_gate_image(tag, published):
            build_gate_image(recipe, tag)
    # Stage everything the static release needs before recording the input hashes.
    subprocess.run([str(HERE / 'tools/fetch-mbedtls.sh')], check=True)
    subprocess.run([str(HERE / 'tools/fetch-openssl.sh')], check=True)
    if not arguments:
        subprocess.run([str(HERE / 'tools/build-musl-toolchain.sh'), '--fetch-release-sources'], check=True)
    command = ['docker', 'run', '--rm', '--init', '--network', 'none', '-v', f'{HERE}:/work', '-w', '/work',
               '-e', 'FORTIS_VERIFY_CONTAINER=1', '-e', 'PYTHONDONTWRITEBYTECODE=1']
    if os.environ.get('FORTIS_VERIFY_REUSE') == '1' and arguments:
        image = subprocess.check_output(['docker', 'image', 'inspect', '--format', '{{.Id}}', tag], text=True)
        command += ['-e', 'VERIFY_IMAGE_ID=' + image.strip()]
    if sys.platform.startswith('linux'):
        command += ['--user', f'{os.getuid()}:{os.getgid()}', '-e', 'HOME=/tmp']
    return subprocess.run(command + [tag, 'python3', 'verify.py', *arguments]).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--stage', choices=STAGES)
    parser.add_argument('--check-inputs', action='store_true')
    options = parser.parse_args()
    if options.check_inputs:
        if not REPORT.is_file() or not passing(json.loads(REPORT.read_text()), input_hashes()):
            print('There is no complete, passing verification report for these files: '
                  'run make verify', file=sys.stderr)
            return 1
        print('The verification report is complete, passing and matches these files')
        return 0
    if os.environ.get('FORTIS_VERIFY_CONTAINER') != '1':
        return outside(sys.argv[1:])
    return inside((options.stage,) if options.stage else STAGES)


if __name__ == '__main__':
    sys.exit(main())
