#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Evidence corruption controls replay actual retained native guest execution.

These controls run zero new HIA compiler or guest processes. Artifact mutations
receive fresh hashes before semantic admission, so hash mismatch is not the gate.
"""
from __future__ import annotations
import contextlib,copy,hashlib,io,json,os,re,struct,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_x86_owner_registration_retire_qemu_v6 as runner
v6=runner.v6
EVIDENCE=Path(os.environ.get('HEPTAKERNEL_REGISTRATION_V6_EVIDENCE',str(ROOT/
    'validation/native-owner-registration-retire-v6-20261226/native-owner-registration-retire-v6-evidence.zip')))


class SourceControls(unittest.TestCase):
    def test_complete_old_source_and_caller_are_retained(self):
        result=v6.source_binding(ROOT)
        self.assertEqual(result['unchanged_original_function_bodies'],38)
        self.assertEqual(result['generation_preserved'],8)
        self.assertFalse(result['physical_reclamation_claimed'])

    def test_every_original_public_entry_is_exercised(self):
        raw=(ROOT/v6.SOURCE).read_text()
        exported=set(raw.splitlines()[1][8:-1].split(','))
        self.assertEqual({r['function'] for r in v6.calls()},exported)
        # Frame validity and quiet hardware remain predicates, not lease grants.
        predicates=[r for r in v6.calls() if 'predicate' in r['name']]
        self.assertEqual([r['result'] for r in predicates],[1,1,0])

    def test_partial_clear_changes_only_the_parked_expected_address(self):
        before=(ROOT/v6.SOURCE).read_bytes();after=v6.source_variant(before,'partial-clear')
        self.assertEqual(len(before),len(after));self.assertNotEqual(before,after)
        self.assertEqual(after.replace(b'{"value":65544}',b'{"value":65536}',1),before)
        self.assertEqual(v6.source_variant(before,'wrong-generation'),before)

    def test_refusal_fixtures_stop_without_any_post_retirement_call(self):
        for case,result in [('wrong-generation',1),('partial-clear',2)]:
            with self.subTest(case=case):
                rows=v6.calls(case);self.assertEqual(len(rows),6)
                self.assertEqual(rows[-1]['result'],result)
                self.assertFalse(any(r['phase']=='post' for r in rows))
                text=v6.fixture_text((ROOT/v6.PARENT_FIXTURE).read_text(),case)
                self.assertNotIn('owner_v6_retire_again_call:',text)


class RetainedEvidence:
    def __init__(self,path):
        self.files={}
        if path.is_dir():
            self.report=json.loads((path/'run/report.json').read_bytes());self.root=str(path.resolve())
            for p in path.rglob('*'):
                if p.is_file():self.files[str(p.relative_to(path))]=p.read_bytes()
        else:
            with zipfile.ZipFile(path) as z:
                manifest=json.loads(z.read('MANIFEST.json'));self.root=manifest['execution_root']
                names=z.namelist()
                if len(names)!=len(set(names)) or set(names)!=set(manifest['files'])|{'MANIFEST.json'}:
                    raise ValueError('Archive inventory differs')
                for name,row in manifest['files'].items():
                    if Path(name).is_absolute() or '..' in Path(name).parts:raise ValueError('Unsafe archive path')
                    raw=z.read(name)
                    if row!={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}:raise ValueError('Archive member changed')
                    self.files[name]=raw
            self.report=json.loads(self.files['run/report.json'])
        self.overrides={}
        if self.report['status']!='PASS':raise ValueError('Expected actual passing native evidence')
    def read(self,row):
        if row['path'] in self.overrides:raw=self.overrides[row['path']]
        else:
            if not row['path'].startswith(self.root+'/'):raise ValueError('Artifact outside retained execution tree')
            raw=self.files[row['path'][len(self.root)+1:]]
        if set(row)!={'path','bytes','sha256'} or row['bytes']!=len(raw) or row['sha256']!=hashlib.sha256(raw).hexdigest():
            raise ValueError('Artifact identity changed')
        return raw
    def resign(self,row,raw):
        self.overrides[row['path']]=raw
        return dict(path=row['path'],bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


class ActualEvidenceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v6.v5.configure(ROOT);cls.evidence=RetainedEvidence(EVIDENCE)
    def setUp(self):
        self.evidence.overrides.clear()
        self.addCleanup(self.evidence.overrides.clear)
        self.reader=mock.patch.object(v6,'read',side_effect=self.evidence.read);self.reader.start();self.addCleanup(self.reader.stop)
    def rows(self,case='native',machine='pc'):
        report=self.evidence.report
        built=next(r for r in report['builds'] if r['case']==case)
        record=copy.deepcopy(next(r for r in report['guest_attempts'] if r['case']==case and r['machine']==machine))
        return built,record
    def replay(self,built,record):
        snapshot=record['snapshots'][0]
        executed=v6.execution(self.evidence.read(record['hardware_log']),built['binding'],snapshot['cpu'])
        return v6.physical(snapshot,built['binding'],executed)
    def corrupt_bss(self,built,record,name,value):
        dump=record['snapshots'][0]['dumps'][1];raw=bytearray(self.evidence.read(dump['file']))
        address=v6.argument(name,built['binding']['symbols']);at=address-dump['address']
        if isinstance(value,int):value=struct.pack('<Q',value)
        raw[at:at+len(value)]=value;dump['file']=self.evidence.resign(dump['file'],bytes(raw))
    def test_all_six_actual_guests_replay_with_exact_final_states(self):
        self.assertEqual(self.evidence.report['actual_guest_executions'],6)
        for case in v6.CASE_NAMES:
            for machine in ('pc','q35'):
                with self.subTest(case=case,machine=machine):
                    result=self.replay(*self.rows(case,machine))
                    self.assertEqual(result['successful_registration_retirements'],int(case=='native'))
                    self.assertEqual(result['quarantine_after_partial_clear'],case=='partial-clear')
                    self.assertEqual(result['precondition_refusals'],{'native':6,'wrong-generation':6,'partial-clear':5}[case])
                    self.assertFalse(result['physical_reclamation_claimed'])
    def test_exact_current_sources_are_in_execution_closure(self):
        for row in self.evidence.report['sources'].values():
            relative=row['path'].removeprefix(self.evidence.root+'/repo/')
            self.assertNotEqual(relative,row['path'])
            self.assertEqual(self.evidence.read(row),(ROOT/relative).read_bytes())
    def test_old_frame_root_or_registration_pointer_cannot_reappear(self):
        for name,value in [('task1_frame','task1_stack_top-160'),('owner_registration+16','owner_epoch')]:
            with self.subTest(name=name):
                built,record=self.rows();self.corrupt_bss(built,record,name,v6.argument(value,built['binding']['symbols']))
                with self.assertRaises(ValueError):self.replay(built,record)
                self.evidence.overrides.clear()
    def test_epoch_reopen_or_generation_reset_is_rejected(self):
        for name,value in [('owner_epoch',6),('owner_epoch',0),('active_task',0),('active_task',9)]:
            with self.subTest(name=name,value=value):
                built,record=self.rows();self.corrupt_bss(built,record,name,value)
                with self.assertRaises(ValueError):self.replay(built,record)
                self.evidence.overrides.clear()
    def test_stale_admission_must_preserve_exact_immediate_roots(self):
        for label in ('stale_epoch','stale_generation','copied_registration','scratch_alias','wrong_sink'):
            built,record=self.rows();self.corrupt_bss(built,record,'owner_v6_'+label+'_state+80',6)
            with self.subTest(label=label),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_unrelated_bytes_and_old_return_records_remain_permanent(self):
        for name in ('owner_lease_last_result','task0_stack+512','task0_stack_top-520','task1_stack_top-160'):
            built,record=self.rows();self.corrupt_bss(built,record,name,0xBAD0BAD0)
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_partial_clear_stays_sealed_without_claiming_root_removal(self):
        for name,value in [('owner_epoch',4),('task1_frame',0),('owner_registration+16',0)]:
            built,record=self.rows('partial-clear');self.corrupt_bss(built,record,name,value)
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_refused_original_entries_must_leave_output_buffers_untouched(self):
        for name in ('owner_v6_fresh_registration','owner_v6_capture','owner_v6_decision'):
            built,record=self.rows();self.corrupt_bss(built,record,name,1)
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_loaded_native_provider_mutation_is_rejected(self):
        built,record=self.rows();dump=record['snapshots'][0]['dumps'][0]
        raw=bytearray(self.evidence.read(dump['file']))
        at=built['binding']['native']['owner']['address']+v6.OLD_CORE-dump['address'];raw[at]^=1
        dump['file']=self.evidence.resign(dump['file'],bytes(raw))
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_forged_clone_reacquisition_return_is_rejected(self):
        built,record=self.rows();first=v6.v5.MODULES['x86_owner_terminal_evidence']
        second=v6.v5.MODULES['x86_owner_terminal_release_evidence_v2']
        text,_=first.icount_retries(self.evidence.read(record['hardware_log']).decode(),built['binding']['points'])
        rows=second.records(text,built['binding']['points'])[0]
        row=next(r for r in rows if r['boundary']=='v6-acquire4_copy-return')
        part=text[row['log_offset']:row['raw_end']]
        changed,n=re.subn(r'RAX=0000000000000000', 'RAX=0000000000000005',part,count=1)
        self.assertEqual(n,1)
        raw=(text[:row['log_offset']]+changed+text[row['raw_end']:]).encode()
        record['hardware_log']=self.evidence.resign(record['hardware_log'],raw)
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_native_retire_body_cannot_be_omitted_from_execution(self):
        built,record=self.rows();first=v6.v5.MODULES['x86_owner_terminal_evidence']
        second=v6.v5.MODULES['x86_owner_terminal_release_evidence_v2']
        text,_=first.icount_retries(self.evidence.read(record['hardware_log']).decode(),built['binding']['points'])
        row=next(r for r in second.records(text,built['binding']['points'])[0] if r['boundary']=='v6-retire-body')
        record['hardware_log']=self.evidence.resign(record['hardware_log'],(text[:row['log_offset']]+text[row['raw_end']:]).encode())
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_qmp_nonempty_control_reply_and_boolean_id_are_rejected(self):
        trace=v6.v5.MODULES['x86_owner_current_frame_guest_evidence']
        for mutation in ('reply','id'):
            built,record=self.rows();journal=[json.loads(x) for x in self.evidence.read(record['qmp_journal']).splitlines()]
            wire=[json.loads(x) for x in self.evidence.read(record['qmp_wire']).splitlines()]
            index=next(i for i,row in enumerate(journal) if row['kind']=='response' and row['value'].get('id')==1)
            if mutation=='reply':journal[index]['value']['return']={'unbound':1}
            else:journal[index]['value']['id']=True
            wire[index]['raw']=json.dumps(journal[index]['value'])+'\n'
            record['qmp_journal']=self.evidence.resign(record['qmp_journal'],(''.join(json.dumps(x)+'\n' for x in journal)).encode())
            record['qmp_wire']=self.evidence.resign(record['qmp_wire'],(''.join(json.dumps(x)+'\n' for x in wire)).encode())
            with self.subTest(mutation=mutation),mock.patch.object(trace,'match_identity',side_effect=self.evidence.read),self.assertRaises(ValueError):
                trace.qmp_binding(record)
            self.evidence.overrides.clear()


class FailureReceiptControls(unittest.TestCase):
    def test_failed_compiler_attempt_is_retained(self):
        class Failed:
            returncode=2
            def communicate(self,*args,**kwargs):return b'',b'refused'
            def poll(self):return self.returncode
        with tempfile.TemporaryDirectory() as temporary:
            attempts=[]
            with mock.patch.object(v6.subprocess,'Popen',return_value=Failed()),self.assertRaises(ValueError):
                v6.compile_native(b'invalid source',Path('/retained/compiler'),Path(temporary)/'attempt',attempts)
            self.assertEqual(len(attempts),1);self.assertTrue(attempts[0]['actual_process_started'])
            self.assertEqual(attempts[0]['returncode'],2)
            self.assertEqual(json.loads((Path(temporary)/'attempt/compile.json').read_bytes()),attempts[0])
    def test_final_replay_failure_cannot_leave_pass_aggregate(self):
        v6.v5.configure(ROOT)
        def fake_identity(path):return dict(path=str(Path(path).resolve()),bytes=0,sha256='0'*64)
        def fake_guest(machine,built,tools,folder,report):
            report['guest_attempts'].append({'actual_process_started':True});return {}
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/'output';argv=['runner','--compiler-dir',temporary,'--rf-compiler-dir',temporary,
                '--qemu-runtime',temporary,'--output',str(output)]
            with mock.patch.object(sys,'argv',argv),mock.patch.object(v6.v5,'configure',return_value={}), \
                mock.patch.object(runner,'source_inputs',return_value={}), \
                mock.patch.object(v6,'source_binding',return_value={}),mock.patch.object(runner,'identity',side_effect=fake_identity), \
                mock.patch.object(runner.recycle.bootstrap,'validate_compiler',return_value={}), \
                mock.patch.object(v6.v5.MODULES['bootstrap_hia_kernel_rf'],'validate_compiler',return_value={}), \
                mock.patch.object(runner.recycle,'qemu_runtime',return_value={'wrapper':{'path':'/qemu'},'binary':{'path':'/binary'}}), \
                mock.patch.object(v6,'shared_providers',return_value={}), \
                mock.patch.object(v6,'build_case',side_effect=lambda *a: {'case':a[1]}), \
                mock.patch.object(runner,'run_machine',side_effect=fake_guest), \
                mock.patch.object(runner,'verify_machine',return_value={'execution':{'actual_registration_phase_calls':1}}), \
                mock.patch.object(runner,'verify',side_effect=ValueError('injected final replay failure')),contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError,'injected final replay failure'):runner.main()
            report=json.loads((output/'report.json').read_bytes())
            self.assertEqual(report['status'],'FAIL');self.assertIn('injected final replay failure',report['error'])
            self.assertEqual(report['actual_guest_executions'],6)
            self.assertEqual(report['actual_compiler_executions'],0)


if __name__=='__main__':unittest.main()
