#!/usr/bin/env python3
"""The gate's own rules: what counts as a passing report, and where its image comes from."""
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify


class ReportTest(unittest.TestCase):
    def report(self, **changes):
        hashes = {'Makefile': 'a' * 64}
        report = {'complete': True, 'inputs_unchanged': True, 'input_sha256': dict(hashes),
                  'stages': {name: {'returncode': 0} for name in verify.STAGES}}
        report.update(changes)
        return report, hashes

    def test_complete_passing_matching_report_counts(self):
        self.assertTrue(verify.passing(*self.report()))

    def test_anything_less_does_not(self):
        for changes in ({'complete': False}, {'inputs_unchanged': False}, {'input_sha256': {'Makefile': 'b' * 64}},
                        {'input_sha256': {'Makefile': 'a' * 64, 'new.cpp': 'c' * 64}},
                        {'stages': {name: {'returncode': 0} for name in verify.STAGES[:-1]}},
                        {'stages': {name: {'returncode': int(name == 'lint')} for name in verify.STAGES}}):
            with self.subTest(changes=changes):
                self.assertFalse(verify.passing(*self.report(**changes)))

    def test_inputs_cover_sources_and_tooling_but_not_build_output(self):
        hashes = verify.input_hashes()
        for name in ('Makefile', 'verify.py', 'orchestrator/native_update.cpp', 'lib/ORIGIN.json',
                     'tools/Dockerfile.verify', 'image/packages.why', 'tests/native_update_test.py'):
            self.assertIn(name, hashes)
        self.assertFalse(any(name.startswith(('build/', 'build-verify/')) or '__pycache__' in name for name in hashes))


class ReuseTest(unittest.TestCase):
    def test_reuse_requires_matching_inputs_and_bytes(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(verify, 'OUTPUT', Path(temp)), \
                mock.patch.object(verify, 'CACHE', Path(temp) / 'cache'), \
                mock.patch.dict(verify.os.environ, VERIFY_IMAGE_ID='image'), \
                mock.patch.object(verify.subprocess, 'run'), mock.patch.object(verify, 'make'):
            root = Path(temp) / 'clang'
            obj = root / 'lib/example.o'
            tls = root / 'openssl-3.5.10-build/libssl.a'
            for file in (obj, tls, root / 'mbedtls-3.6.7/library/libmbedtls.a', root / 'native-controller'):
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b'original')
            identity = verify.cache_identity('clang', {'lib/example.cpp': 'a'})
            verify.save_cache('clang', identity)
            shutil.rmtree(root)
            for key in ('image', 'cpu', 'mode', 'tls'):
                verify.restore_cache('clang', dict(identity, **{key: 'changed'}))
                self.assertFalse(root.exists())
            verify.restore_cache('clang', dict(identity, sources='changed'))
            self.assertTrue(tls.exists())
            self.assertFalse(obj.exists())
            verify.restore_cache('clang', identity)
            self.assertEqual(obj.read_bytes(), b'original')
            self.assertFalse((root / 'native-controller').exists())
            shutil.rmtree(root)
            (verify.CACHE / tls.relative_to(root)).write_bytes(b'corrupt')
            verify.restore_cache('clang', identity)
            self.assertFalse(root.exists())


class GateImageTest(unittest.TestCase):
    """The image is pulled when it is published, and built here when it is not."""
    recipe = Path(verify.__file__).resolve().parent / 'tools/Dockerfile.verify'

    source_calls = ['fetch-mbedtls.sh', 'fetch-openssl.sh', 'build-musl-toolchain.sh --fetch-release-sources']

    def run_outside(self, results, arguments=()):
        """Run the launcher with docker replaced; `results` maps a docker verb to its return code or exception."""
        calls = []

        def fake(command, **options):
            calls.append(command[1] if command[0] == 'docker' else ' '.join([Path(command[0]).name, *command[1:]]))
            result = results.get(calls[-1], 0)
            if isinstance(result, Exception):
                raise result
            return subprocess.CompletedProcess(command, result)
        with mock.patch.object(verify.subprocess, 'run', fake), mock.patch.object(verify.time, 'sleep', lambda _: None), \
                mock.patch.dict(verify.os.environ, {}, clear=False):
            verify.os.environ.pop('FORTIS_VERIFY_BUILD_IMAGE', None)
            return verify.outside(arguments), calls

    def test_names_follow_the_recipe_and_the_processor(self):
        tag, published = verify.gate_image_names(self.recipe)
        version = tag.partition(':')[2]
        self.assertRegex(version, '^[0-9a-f]{12}$')
        self.assertRegex(published, f'^ghcr.io/fortisnet/node-os-verify:{version}-(x86_64|aarch64)$')

    def test_an_image_on_this_machine_is_used_as_it_is(self):
        self.assertEqual(self.run_outside({}), (0, ['image', *self.source_calls, 'run']))

    def test_a_single_stage_fetches_only_its_test_inputs(self):
        self.assertEqual(self.run_outside({}, ['--stage', 'python']),
                         (0, ['image', 'fetch-mbedtls.sh', 'fetch-openssl.sh', 'run']))

    def test_the_published_image_is_pulled_instead_of_built(self):
        self.assertEqual(self.run_outside({'image': 1}),
                         (0, ['image', 'pull', 'tag', *self.source_calls, 'run']))

    def test_without_a_published_image_it_is_built_here(self):
        self.assertEqual(self.run_outside({'image': 1, 'pull': 1}),
                         (0, ['image', 'pull', 'build', *self.source_calls, 'run']))

    def test_a_stalled_pull_is_given_up_and_the_image_built_here(self):
        stalled = subprocess.TimeoutExpired(['docker', 'pull'], verify.GATE_IMAGE_PULL_SECONDS)
        self.assertEqual(self.run_outside({'image': 1, 'pull': stalled}),
                         (0, ['image', 'pull', 'build', *self.source_calls, 'run']))

    def test_a_stalled_build_is_tried_again_and_then_reported(self):
        stalled = subprocess.TimeoutExpired(['docker', 'build'], verify.GATE_IMAGE_BUILD_SECONDS)
        with self.assertRaises(SystemExit):
            self.run_outside({'image': 1, 'pull': 1, 'build': stalled})


if __name__ == '__main__':
    unittest.main()
