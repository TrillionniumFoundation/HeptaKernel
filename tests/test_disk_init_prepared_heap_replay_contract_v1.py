#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Python file/JSON regressions; no guest, compiler or native subject."""
from __future__ import annotations
import ast,copy,hashlib,json,sys,tempfile,types,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import disk_init_prepared_heap_replay_contract_v1 as c

class ReplayContracts(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='heptakernel-replay-contract-')
        self.base=Path(self.tmp.name);self.output=self.base/'campaign'
        self.case=self.output/'pc-load-store';self.case.mkdir(parents=True)
        self.raw=b'disk-init bytes\0\xff\n';self.log=self.case/'debug.log';self.log.write_bytes(self.raw)
        self.target=self.base/'replay';self.target.mkdir()
    def tearDown(self):self.tmp.cleanup()
    def capture(self):return c.capture_debug_log(str(self.output),'pc-load-store')
    def prepare(self,row,target=None):
        return c.prepare_debug_log(row,str(self.output),'pc-load-store',target or self.target)

    def test_capture_and_copy_exact_binary_log(self):
        row=self.capture();before=self.log.stat()
        self.assertEqual(row,dict(path=str(self.log),bytes=len(self.raw),sha256=hashlib.sha256(self.raw).hexdigest()))
        self.assertEqual(self.prepare(row),row)
        self.assertEqual((self.target/'debug.log').read_bytes(),self.raw)
        self.assertEqual(self.log.read_bytes(),self.raw)
        self.assertEqual(self.log.stat().st_mtime_ns,before.st_mtime_ns)

    def test_actual_case_destination_does_not_rewrite(self):
        before=self.log.stat();self.prepare(self.capture(),self.case)
        self.assertEqual((self.log.stat().st_ino,self.log.stat().st_mtime_ns),(before.st_ino,before.st_mtime_ns))

    def test_same_bytes_at_another_source_are_refused(self):
        row=self.capture();outside=self.base/'outside.log';outside.write_bytes(self.raw);row['path']=str(outside)
        with self.assertRaisesRegex(AssertionError,'campaign anchor'):self.prepare(row)
        self.assertFalse((self.target/'debug.log').exists())

    def test_changed_source_and_identity_fields_are_refused(self):
        row=self.capture();self.log.write_bytes(self.raw+b'changed')
        with self.assertRaisesRegex(AssertionError,'captured identity'):self.prepare(row)
        self.log.write_bytes(self.raw)
        for key,value in (('bytes',len(self.raw)+1),('bytes',True),('sha256','0'*64)):
            bad=dict(row);bad[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(AssertionError):self.prepare(bad)
        self.assertFalse((self.target/'debug.log').exists())

    def test_existing_destination_is_never_overwritten(self):
        row=self.capture();target=self.target/'debug.log';target.write_bytes(b'preserve')
        with self.assertRaisesRegex(AssertionError,'existing observation log'):self.prepare(row)
        self.assertEqual(target.read_bytes(),b'preserve')
        target.write_bytes(self.raw);before=target.stat();self.prepare(row)
        self.assertEqual((target.stat().st_ino,target.stat().st_mtime_ns),(before.st_ino,before.st_mtime_ns))

    def test_symlink_source_and_case_escape_are_refused(self):
        row=self.capture();other=self.base/'real.log';self.log.rename(other);self.log.symlink_to(other)
        with self.assertRaises(AssertionError):self.prepare(row)
        for name in ('','.','..','../case','/absolute','nested/case','nested\\case'):
            with self.subTest(name=name),self.assertRaises(AssertionError):c.debug_log_path(str(self.output),name)

    def invoke_inspector(self,semantic_failure=False):
        # Only the ordinary Python function AST is loaded. Its guest/native
        # dependencies are stubs; the actual runner module is never imported.
        runner=ROOT/'tools/run_disk_init_prepared_heap_guest_v1.py'
        node=next(n for n in ast.parse(runner.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='inspect_case')
        image=self.base/'fixture.bin';image.write_bytes(b'ordinary file fixture')
        digest=hashlib.sha256(image.read_bytes()).hexdigest()
        redirected=self.base/'modified-dump';redirected.mkdir()
        (redirected/'debug.log').write_bytes(b'wrong-log')
        result=dict(case=dict(name='pc-load-store',scenario='load-store'),
            fixture=dict(program={},image=str(image),image_sha256=digest),
            machine=dict(dumps={'kernel-memory':dict(file=dict(path=str(redirected/'kernel-memory.bin')))}),
            disk_before_sha256=digest,debug_log=self.capture())
        report=dict(output=str(self.output),view={});before=copy.deepcopy(report);seen=[]
        def observe(destination,*args):
            self.assertEqual((destination/'debug.log').read_bytes(),self.raw);seen.append(destination)
            if semantic_failure:raise AssertionError('deliberate byte mismatch')
            return dict(completed_returns=1)
        scope=dict(Path=Path,sha=lambda raw:hashlib.sha256(raw).hexdigest(),prepare_debug_log=c.prepare_debug_log,
            programs=types.SimpleNamespace(verify=lambda *args:dict(status='fixture-stub')),
            retained=types.SimpleNamespace(machine_custody=lambda *args:None),
            oracle=types.SimpleNamespace(stimulus=lambda case:([{}],[]),definitions=lambda:[dict(label='load-store',operation=None)]),
            observer=types.SimpleNamespace(observe=observe))
        exec(compile(ast.Module(body=[node],type_ignores=[]),str(runner)+':inspect_case','exec'),scope)
        try:return scope['inspect_case'](result,report,self.target)
        finally:
            self.assertEqual(seen,[self.target]);self.assertEqual(report,before)
            self.assertEqual(result['debug_log'],self.capture())

    def test_redirected_dump_keeps_campaign_log_anchor(self):
        self.assertEqual(self.invoke_inspector()['completed_returns'],1)

    def test_log_checks_do_not_mask_semantic_control_failure(self):
        with self.assertRaisesRegex(AssertionError,'deliberate byte mismatch'):self.invoke_inspector(True)

    def test_integer_keys_and_tuples_match_saved_json(self):
        actual={'tables':{4231168:(1,2,3),4235264:[4,5]},'flags':(True,False,None)}
        self.assertEqual(c.canonical_json(actual),c.canonical_json(json.loads(json.dumps(actual))))
        self.assertEqual(json.loads(c.canonical_json({1:'one','01':'zero',-1:'minus'})),{'1':'one','01':'zero','-1':'minus'})

    def test_stringification_collisions_are_refused_recursively(self):
        for value in ({1:'integer','1':'string'},{'nested':[{0:1,'0':2}]}):
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'JSON key collision'):c.canonical_json(value)

    def test_unsupported_keys_values_and_nonfinite_numbers_are_refused(self):
        for key in (True,None,1.5,()):
            with self.subTest(key=key),self.assertRaises(TypeError):c.canonical_json({key:'value'})
        for value in (b'bytes',set(),object()):
            with self.subTest(kind=type(value).__name__),self.assertRaises(TypeError):c.canonical_json(value)
        for value in (float('nan'),float('inf'),float('-inf')):
            with self.subTest(value=value),self.assertRaises(ValueError):c.canonical_json(value)

    def test_cycles_and_scalar_types_are_preserved(self):
        cycle=[];cycle.append(cycle)
        with self.assertRaisesRegex(ValueError,'cyclic'):c.canonical_json(cycle)
        shared=[1,2];self.assertEqual(c.canonical_json([shared,shared]),'[[1,2],[1,2]]')
        self.assertNotEqual(c.canonical_json(True),c.canonical_json(1))
        self.assertNotEqual(c.canonical_json(1),c.canonical_json(1.0))
        self.assertNotEqual(c.canonical_json(None),c.canonical_json('null'))

if __name__=='__main__':unittest.main()
