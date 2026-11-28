#!/usr/bin/env python3
"""See the host's pages on your own computer while you change them: no host,
no node, no Docker.

  python3 tools/homepage_check.py                   serve them at http://127.0.0.1:8000/
  python3 tools/homepage_check.py --port 9000       on another port
  python3 tools/homepage_check.py --write DIR       write every page of every scenario into DIR and stop

The pages are made by the orchestrator's own code (orchestrator/pages.cpp,
assets/page-shell.html and the brand files beside it), from placeholder
facts in tools/homepage_check.cpp: a set of scenarios, such as a host being
set up, a healthy one, one with an update on its way, a stopped node. So what
you see is what a host shows, for that situation.

Open http://127.0.0.1:8000/scenarios to choose a scenario; the choice is kept
while you follow the pages' own links (/health, /health.json, /node.json).
Change the page code or the design and reload: the preview is rebuilt when
any of its files has changed, and a build error is shown in the browser.

Needs a C++23 compiler (CXX, default c++) and the pinned Mbed TLS archive in
.deps/, which tools/fetch-mbedtls.sh downloads. Only the archive's headers are
used. Builds into build/homepage-check/, which git ignores.
"""
import argparse
import hashlib
import html
import http.cookies
import http.server
import os
import platform
import shlex
import subprocess
import sys
import tarfile
import threading
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / 'build' / 'homepage-check'
PROGRAM = BUILD / 'homepage_check'
MBEDTLS_VERSION = '3.6.7'
ARCHIVE = ROOT / '.deps' / f'mbedtls-{MBEDTLS_VERSION}.tar.bz2'
# What the preview is made of: a change to any of these rebuilds it.
SOURCES = [ROOT / 'orchestrator' / 'pages.cpp', ROOT / 'orchestrator' / 'pages.h',
           ROOT / 'orchestrator' / 'native_control_support.h', ROOT / 'tools' / 'homepage_check.cpp',
           ROOT / 'tools' / 'embed_page.py', *sorted((ROOT / 'assets').iterdir())]
# The path a browser asks for, and the file the orchestrator writes for it.
PAGES = {'/': 'index.html', '/index.html': 'index.html', '/health': 'health.html', '/health.html': 'health.html',
         '/health.json': 'health.json', '/node.json': 'node.json'}
TYPES = {'.html': 'text/html; charset=utf-8', '.json': 'application/json'}
DEFAULT_SCENARIO = 'serving'
# Page loads arrive together: one build at a time.
BUILDING = threading.Lock()


def fingerprint():
    digest = hashlib.sha256()
    for path in SOURCES:
        digest.update(path.name.encode() + b'\0' + path.read_bytes())
    return digest.hexdigest()


def headers():
    """The Mbed TLS headers that pages.h includes, from the pinned archive."""
    include = BUILD / f'mbedtls-{MBEDTLS_VERSION}' / 'include'
    if include.is_dir():
        return include
    if not ARCHIVE.exists():
        subprocess.run([str(ROOT / 'tools' / 'fetch-mbedtls.sh')], cwd=ROOT, check=True)
    with tarfile.open(ARCHIVE) as archive:
        members = [m for m in archive.getmembers()
                   if m.name.startswith(f'mbedtls-{MBEDTLS_VERSION}/include/') and (m.isfile() or m.isdir())]
        archive.extractall(BUILD, members=members, filter='data')
    return include


def build():
    """Build the preview program if any of its files changed. Returns None, or the build's error output."""
    with BUILDING:
        return build_now()


def build_now():
    stamp = BUILD / 'fingerprint'
    current = fingerprint()
    if PROGRAM.exists() and stamp.exists() and stamp.read_text() == current:
        return None
    BUILD.mkdir(parents=True, exist_ok=True)
    generated = BUILD / 'generated'
    generated.mkdir(exist_ok=True)
    result = subprocess.run([sys.executable, str(ROOT / 'tools' / 'embed_page.py'), str(generated / 'page_shell.inc')],
                            cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        return result.stdout + result.stderr
    command = shlex.split(os.environ.get('CXX', 'c++')) + [
        '-std=c++23', '-O1', '-Wall', '-Wextra',
        '-DFORTIS_ORCHESTRATOR_VERSION="preview"',
        '-DMBEDTLS_THREADING_C', '-DMBEDTLS_THREADING_PTHREAD', '-DMBEDTLS_USER_CONFIG_FILE="fortis_mbedtls_config.h"',
        f'-I{headers()}', f'-I{ROOT / "orchestrator"}', f'-I{ROOT / "lib"}', f'-I{generated}',
        str(ROOT / 'orchestrator' / 'pages.cpp'), str(ROOT / 'tools' / 'homepage_check.cpp'), '-o', str(PROGRAM)]
    if platform.system() == 'Darwin':
        # The orchestrator is Linux software. Its shared header copies file
        # times with Linux's names for them; the pages never use that code,
        # but it must compile: macOS spells the same fields this way.
        command[1:1] = ['-Dst_atim=st_atimespec', '-Dst_mtim=st_mtimespec']
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        return ' '.join(shlex.quote(part) for part in command) + '\n\n' + result.stdout + result.stderr
    stamp.write_text(current)
    return None


def scenarios():
    listed = subprocess.run([str(PROGRAM), '--list'], capture_output=True, text=True, check=True).stdout
    return dict(line.split('\t', 1) for line in listed.splitlines())


def render(scenario, page):
    return subprocess.run([str(PROGRAM), scenario, page], capture_output=True, check=True).stdout


def scenario_page(names, chosen):
    rows = ''.join(
        f'<li><a href="/?scenario={html.escape(name)}">{html.escape(name)}</a>'
        f'{" (shown now)" if name == chosen else ""}<br><small>{html.escape(what)}</small></li>'
        for name, what in names.items())
    return ('<!DOCTYPE html><meta charset="utf-8"><title>Page preview: scenarios</title>'
            '<style>body{font:16px/1.5 system-ui;max-width:720px;margin:40px auto;padding:0 20px}'
            'li{margin:0 0 14px}small{color:#555}</style>'
            '<h1>Page preview</h1><p>Placeholder facts for each situation a host can be in. The choice is kept '
            'while you follow the pages\' own links. The pages: <a href="/">/</a>, <a href="/health">/health</a>, '
            '<a href="/health.json">/health.json</a>, <a href="/node.json">/node.json</a>.</p>'
            f'<ul>{rows}</ul>').encode()


class Preview(http.server.BaseHTTPRequestHandler):
    def send(self, status, body, kind='text/html; charset=utf-8', cookie=None):
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        if cookie:
            # A scenario name from the list (letters and hyphens), never text from the request.
            self.send_header('Set-Cookie', f'scenario={cookie}; Path=/; SameSite=Strict')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        error = build()
        if error:
            return self.send(500, ('Build failed:\n\n' + error).encode(), 'text/plain; charset=utf-8')
        names = scenarios()
        asked = urllib.parse.parse_qs(url.query).get('scenario', [None])[0]
        jar = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
        kept = jar['scenario'].value if 'scenario' in jar else None
        # Only a name from the program's own list is used or written back: what
        # the request says is compared with the list, never copied out of it.
        def listed(wanted):
            return next((name for name in names if name == wanted), None)
        chosen = listed(asked) or listed(kept) or listed(DEFAULT_SCENARIO) or next(iter(names))
        cookie = listed(asked)
        if url.path == '/scenarios':
            return self.send(200, scenario_page(names, chosen), cookie=cookie)
        page = PAGES.get(url.path)
        if not page:
            return self.send(404, (f'{url.path} belongs to the node, which this preview does not run. '
                                   'Back to the pages: /scenarios\n').encode(), 'text/plain; charset=utf-8')
        self.send(200, render(chosen, page), TYPES[Path(page).suffix], cookie=cookie)

    def log_message(self, format, *args):
        sys.stderr.write('  ' + format % args + '\n')


def write_all(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for name in scenarios():
        for page in sorted(set(PAGES.values())):
            (folder / f'{name}-{page}').write_bytes(render(name, page))
    print(f'Wrote {len(scenarios()) * len(set(PAGES.values()))} pages into {folder}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--write', type=Path, metavar='DIR', help='write every page of every scenario into DIR')
    options = parser.parse_args()
    error = build()
    if error:
        raise SystemExit('Build failed:\n\n' + error)
    if options.write:
        return write_all(options.write)
    # Your own computer only: the preview is not for the network.
    server = http.server.ThreadingHTTPServer(('127.0.0.1', options.port), Preview)
    print(f'Page preview at http://127.0.0.1:{options.port}/  (scenarios: http://127.0.0.1:{options.port}/scenarios)')
    print('Change orchestrator/pages.cpp or assets/ and reload. Ctrl-C stops it.')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()


if __name__ == '__main__':
    main()
