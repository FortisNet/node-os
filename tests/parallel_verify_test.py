"""A partial report must never stand in for a complete release gate."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import parallel_verify as parallel


class ParallelGate(unittest.TestCase):
    def setUp(self):
        self.workflow = {'sha': 'a'*40, 'run': '123', 'architecture': 'aarch64'}
        self.hashes = {'Makefile': 'b'*64}
        self.reports = {
            name: dict(complete=False, started_at='2026-12-17T00:01:00Z',
                       workflow=self.workflow.copy(), inputs_unchanged=True,
                       input_sha256=self.hashes.copy(), stages={name: {'returncode': 0}},
                       gate_layers='c'*64, tool_versions={'clang': '18'})
            for name in parallel.verify.STAGES}

    def test_all_pass(self):
        result = parallel.combine(self.reports, self.workflow, self.hashes)
        self.assertTrue(parallel.verify.passing(result, self.hashes))
        self.assertEqual(len(result['stages']), 7)

    def test_missing_or_extra(self):
        for stage in parallel.verify.STAGES:
            reports = self.reports.copy()
            del reports[stage]
            with self.assertRaises(ValueError):
                parallel.combine(reports, self.workflow, self.hashes)
        with self.assertRaises(ValueError):
            parallel.combine(dict(self.reports, duplicate={}), self.workflow, self.hashes)

    def test_mixed_evidence_fails(self):
        for field, value in [('workflow', dict(self.workflow, run='9')),
                             ('workflow', dict(self.workflow, sha='f'*40)),
                             ('workflow', dict(self.workflow, architecture='x86_64')),
                             ('input_sha256', {}), ('gate_layers', 'e'*64),
                             ('tool_versions', {'clang': '19'}), ('inputs_unchanged', False),
                             ('complete', True), ('stages', {'clang': {'returncode': 0}}),
                             ('stages', {'gcc': {'returncode': 1}})]:
            with self.subTest(field=field, value=value):
                reports = copy.deepcopy(self.reports)
                reports['gcc'][field] = value
                with self.assertRaises(ValueError):
                    parallel.combine(reports, self.workflow, self.hashes)


if __name__ == '__main__':
    unittest.main()
