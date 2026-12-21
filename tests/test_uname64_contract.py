"""Pure contract and saved-observation parser controls; no HIA calls or guests."""
from __future__ import annotations
import copy
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import author_x86_uname64 as author
import uname64_model as model
import uname64_native_support as native
import test_x86_uname64 as runner


class Contract(unittest.TestCase):
    def test_deterministic_owner_and_primary_linux_inputs(self):
        binding = native.binding()
        self.assertEqual(author.source(),author.SOURCE.read_bytes())
        self.assertEqual(binding['source_sha256'],
                         'c31a231fd33d31250da87c8d0a3fa79065d399c964012395b911614e35cb67de')
        self.assertEqual([row['offset'] for row in binding['contract']['uts']['fields']],
                         [0,65,130,195,260,325])
        rows = author.primary_sources()
        self.assertEqual(len(rows),3)
        self.assertEqual({row['commit'] for row in rows},{author.COMMIT})
        self.assertIn(b'char domainname[__NEW_UTS_LEN + 1];',
                      (ROOT/rows[0]['path']).read_bytes())
        self.assertFalse(binding['runtime_qualified'])

    def test_changed_hia_or_contract_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)/'changed'
            target.write_bytes(author.SOURCE.read_bytes().replace(
                b'{"value":6295162}',b'{"value":6295163}',1))
            with patch.object(author,'SOURCE',target):
                with self.assertRaises(ValueError):
                    author.check()
            broken = json.loads(author.ABI.read_bytes())
            broken['output']['last_valid_address'] += 1
            target.write_text(json.dumps(broken))
            with patch.object(author,'ABI',target):
                with self.assertRaises(ValueError):
                    author.check()

    def test_original_native_verifier_identity_is_required(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)/'verifier.py'
            target.write_bytes(native.VERIFIER_REFERENCE.read_bytes()+b'\n')
            with patch.object(native,'VERIFIER_REFERENCE',target):
                with self.assertRaisesRegex(ValueError,'original native verifier'):
                    native.binding()

    def test_complete_finite_fixture_inventory(self):
        summary = model.pure_preflight()
        self.assertEqual(summary['cases'],4730)
        self.assertEqual(summary['statuses'],{'0':4525,'-22':157,'-38':22,'-14':26})
        self.assertEqual(summary['groups'],{
            'all-valid-offsets':3707,'field-lengths':260,'embedded-nul-tail':252,
            'every-snapshot-byte':390,'full64-pointer-refusal':26,'low32-number-admission':8,
            'number-refusal':21,'root-extents':12,'full64-declared-extents':9,
            'precedence':3,'unused-registers':42})
        self.assertEqual(summary['fixture_sha256'],
                         'cfea39c2e0db52e82180c06086f443afdc2620422e5c96868ddb33af1bda3888')
        self.assertEqual(summary['native_calls'],0)

    def test_full_pointer_and_last_complete_interval(self):
        uts = model.identity_record()
        for pointer,code in ((model.BASE,0),(model.BASE+3706,0),(model.BASE+3707,-14),
                (model.BASE-1,-14),(model.BASE|(1 << 32),-14),
                (model.BASE|(1 << 63),-14),(model.MASK,-14)):
            with self.subTest(pointer=pointer):
                before = (model.saved(pointer=pointer),uts,model.DIRTY)
                result = model.expected(before)
                self.assertEqual(result.status,code)
                if code:
                    self.assertEqual(result.after,before)
                else:
                    at = pointer-model.BASE
                    self.assertEqual(result.after[2],model.DIRTY[:at]+uts+model.DIRTY[at+390:])

    def test_embedded_nul_preserves_all_remaining_field_bytes(self):
        for field in (1,2,3,5):
            uts = bytearray(model.identity_record())
            uts[field*65:(field+1)*65] = b'A\0'+bytes([0x81])*62+b'\0'
            before = (model.saved(),bytes(uts),model.DIRTY)
            result = model.expected(before)
            self.assertEqual(result.status,0)
            self.assertEqual(result.after[2][:390],bytes(uts))
            self.assertEqual(result.after[:2],before[:2])

    def test_each_terminal_byte_refuses_without_any_write(self):
        for field in range(6):
            uts = bytearray(model.identity_record())
            uts[field*65+64] = 0xff
            before = (model.saved(),bytes(uts),model.DIRTY)
            result = model.expected(before)
            self.assertEqual((result.status,result.phase),(-22,'field-termination'))
            self.assertEqual(result.after,before)

    def test_full_extent_and_precedence(self):
        uts = bytearray(model.identity_record())
        uts[389] = 1
        before = (model.saved(number=62,pointer=0),bytes(uts),model.DIRTY)
        self.assertEqual(model.expected(before).status,-38)
        for root,length in enumerate((128,390,4096)):
            declared = [128,390,4096]
            declared[root] = (1 << 32)|length
            result = model.expected(before,declared)
            self.assertEqual((result.status,result.phase),(-22,'root-extents'))
            self.assertEqual(result.after,before)
        before = (model.saved(pointer=0),bytes(uts),model.DIRTY)
        self.assertEqual(model.expected(before).status,-22)

    def test_low32_number_and_x32_refusal(self):
        for high in (0,1,0xffffffff):
            before = (model.saved(number=(high << 32)|63),model.identity_record(),model.DIRTY)
            self.assertEqual(model.expected(before).status,0)
        for number in (62,64,0x4000003f,model.MASK):
            before = (model.saved(number=number),model.identity_record(),model.DIRTY)
            result = model.expected(before)
            self.assertEqual(result.status,-38)
            self.assertEqual(result.after,before)

    def test_protected_fixture_inventory_and_required_refusals(self):
        rows = list(runner.guard_cases(model.identity_record()))
        self.assertEqual(len(rows),26)
        counts = {}
        for case,_ in rows:
            outcome = model.expected(case.before,case.lengths)
            self.assertEqual(outcome.status,case.known_status)
            counts[outcome.status] = counts.get(outcome.status,0)+1
        self.assertEqual(counts,{0:4,-14:6,-22:15,-38:1})
        self.assertEqual(sum(case.group=='guard-empty-inaccessible-root' for case,_ in rows),3)

    def test_native_requires_explicit_optin(self):
        with self.assertRaisesRegex(ValueError,'explicit --native'):
            native.require_native(False)


class SavedParser(unittest.TestCase):
    """Synthetic parser fixtures establish no executed-native qualification."""

    @staticmethod
    def fixture_trace(path,mutator=None,*,extra=False,truncate=False):
        with gzip.open(path,'wt',encoding='utf-8') as stream:
            for index,case in enumerate(model.cases()):
                initial = runner.fixture_row(index,case)
                outcome = model.expected(case.before,case.lengths)
                output = dict(event='output',index=index,raw_return=outcome.raw,
                    after=[value.hex() for value in outcome.after],
                    canaries=[[runner.CANARY.hex(),runner.CANARY.hex()]]*3)
                if index == 0 and mutator is not None:
                    mutator(initial,output)
                stream.write(json.dumps(initial)+'\n')
                if truncate and index == 0:
                    break
                stream.write(json.dumps(output)+'\n')
                if mutator is not None:
                    break
            if extra:
                stream.write('{}\n')

    def test_complete_synthetic_trace_and_extra_record_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'synthetic.gz'
            self.fixture_trace(path)
            observed = runner.replay_trace(path,model.identity_record())
            self.assertEqual(observed['native_calls_replayed'],4730)
            self.assertEqual(observed['new_native_calls'],0)
            self.fixture_trace(path,extra=True)
            with self.assertRaisesRegex(ValueError,'extra saved trace'):
                runner.replay_trace(path,model.identity_record())

    def test_saved_bytes_return_canary_fixture_and_truncation_rejected(self):
        controls = {
            'return': lambda i,o:o.update(raw_return=1),
            'boolean-return': lambda i,o:o.update(raw_return=False),
            'root-byte': lambda i,o:o['after'].__setitem__(2,'00'+o['after'][2][2:]),
            'readonly-root': lambda i,o:o['after'].__setitem__(0,'00'+o['after'][0][2:]),
            'canary': lambda i,o:o['canaries'].__setitem__(0,['00'*32,runner.CANARY.hex()]),
            'fixture': lambda i,o:i.update(label='substituted'),
            'declared-extent': lambda i,o:i.update(lengths=[128,390,1 << 32]),
            'missing-root': lambda i,o:o.update(after=o['after'][:-1]),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'synthetic.gz'
            for label,mutator in controls.items():
                with self.subTest(control=label):
                    self.fixture_trace(path,mutator)
                    with self.assertRaises((ValueError,KeyError)):
                        runner.replay_trace(path,model.identity_record())
            self.fixture_trace(path,truncate=True)
            with self.assertRaisesRegex(ValueError,'missing trace'):
                runner.replay_trace(path,model.identity_record())


if __name__ == '__main__':
    unittest.main()

