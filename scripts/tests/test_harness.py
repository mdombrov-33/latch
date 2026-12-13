"""Test the harness in isolated temporary repositories, never change real feature state."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness import Harness, write_json


class HarnessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ('harness/evidence', 'harness/milestones', 'docs/security'):
            (self.root / name).mkdir(parents=True)
        (self.root / 'docs/security/invariants.md').write_text('| SEC-01 | test |')
        (self.root / 'harness/milestones/M00.md').write_text('test')
        self.registry = {'schema_version': 1, 'features': [self.feature('F001'), self.feature('F002', ['F001'])]}
        write_json(self.root / 'harness/features.json', self.registry)
        write_json(self.root / 'harness/state.json', {'schema_version': 1, 'active': None, 'records': {'F001': {'status':'pending'}, 'F002': {'status':'pending'}}})
        self.h = Harness(self.root)
        self.h.validate()
        self.suppress = contextlib.redirect_stdout(io.StringIO())
        self.suppress.__enter__()
        self.addCleanup(self.suppress.__exit__, None, None, None)

    @staticmethod
    def feature(k, deps=None):
        return {'id':k,'title':'test','milestone':'M00','depends_on':deps or [], 'references':['docs/security/invariants.md'],'invariants':['SEC-01'],'acceptance':['run actual command'],'checks':[{'cwd':'.','argv':[sys.executable,'-c','print("test")'],'timeout':5}]}

    def reload(self):
        self.h = Harness(self.root)
        self.h.validate()

    def test_success_and_persistence(self):
        self.assertEqual(self.h.next(), 'F001')
        self.h.start('F001')
        self.assertEqual(self.h.next(), 'F001')
        self.assertEqual(self.h.verify('F001'), 0)
        self.reload()
        self.assertEqual(self.h.records['F001']['status'], 'passing')
        self.assertEqual(self.h.next(), 'F002')
        self.assertTrue((self.root/self.h.records['F001']['evidence']).is_file())

    def test_dependencies_and_single_active(self):
        with self.assertRaises(ValueError): self.h.start('F002')
        self.h.start('F001')
        with self.assertRaises(ValueError): self.h.start('F002')
        self.h.start('F001')
        self.assertEqual(self.h.state['active'],'F001')

    def test_failed_verification_stays_active(self):
        self.registry['features'][0]['checks'][0]['argv'] = [sys.executable,'-c','raise SystemExit(3)']
        write_json(self.root/'harness/features.json', self.registry)
        self.reload()
        self.h.start('F001')
        self.assertEqual(self.h.verify('F001'), 1)
        self.reload()
        self.assertEqual(self.h.records['F001']['status'], 'active')
        self.assertEqual(self.h.records['F002']['status'], 'pending')
        ev = json.loads((self.root/self.h.records['F001']['last_failed_evidence']).read_text())
        self.assertEqual(ev['results'][0]['exit_code'],3)

    def test_missing_executable_fails(self):
        self.registry['features'][0]['checks'][0]['argv'] = ['__nonexistent_command_for_harness_test__']
        write_json(self.root/'harness/features.json', self.registry)
        self.reload()
        self.h.start('F001')
        self.assertEqual(self.h.verify('F001'), 1)
        self.assertEqual(self.h.records['F001']['status'], 'active')

    def test_block_and_reopen(self):
        self.h.start('F001'); self.h.block('F001','dependency unavailable')
        self.assertIsNone(self.h.next())
        self.h.reopen('F001','dependency restored')
        self.assertEqual(self.h.next(),'F001')
        self.h.start('F001'); self.assertEqual(self.h.verify('F001'),0)
        self.h.start('F002'); self.assertEqual(self.h.verify('F002'),0)
        self.h.reopen('F001','regression')
        self.reload()
        self.assertEqual(self.h.records['F002']['status'],'pending')
        self.assertEqual(len(list((self.root/'harness/evidence').glob('*.json'))),2)

    def test_missing_evidence_rejected(self):
        self.h.start('F001'); self.assertEqual(self.h.verify('F001'),0)
        (self.root/self.h.records['F001']['evidence']).unlink()
        with self.assertRaises(ValueError): self.h.validate()

    def test_changed_spec_invalidates_evidence(self):
        self.h.start('F001'); self.assertEqual(self.h.verify('F001'),0)
        self.registry['features'][0]['acceptance'].append('new requirement')
        write_json(self.root/'harness/features.json',self.registry)
        self.h = Harness(self.root)
        with self.assertRaises(ValueError): self.h.validate()
        self.h.reopen('F001','spec changed')
        self.h.validate()

    def test_unknown_dependency_rejected(self):
        self.registry['features'][0]['depends_on']=['F999']
        write_json(self.root/'harness/features.json',self.registry)
        with self.assertRaises(ValueError): Harness(self.root).validate()

    def test_escape_reference_rejected(self):
        self.registry['features'][0]['references']=['../../etc/passwd']
        write_json(self.root/'harness/features.json',self.registry)
        with self.assertRaises(ValueError): Harness(self.root).validate()


if __name__ == '__main__': unittest.main()
