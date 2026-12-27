#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay genuine retained guests and reject freshly rehashed lifetime corruption."""
from __future__ import annotations
import copy,json,os,re,struct,sys,unittest
from pathlib import Path
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_x86_owner_stack_reclaim_qemu_v7 as runner
from test_x86_owner_registration_retire_v6 import RetainedEvidence
v7=runner.v7
EVIDENCE=Path(os.environ.get('HEPTAKERNEL_STACK_V7_EVIDENCE',str(ROOT/
    'validation/native-owner-stack-reclaim-v7-20261226/native-owner-stack-reclaim-v7-evidence.zip')))


class SourceControls(unittest.TestCase):
    def test_exact_source_specialization_and_complete_recycler(self):
        proof=v7.source_binding(ROOT)
        self.assertEqual(len(proof['explicit_layout_specializations']),4)
        self.assertEqual({r['function'] for r in proof['explicit_layout_specializations']},{'f38','f39','f40'})
        self.assertEqual(proof['initial_allocator_generation'],1)
        self.assertEqual(proof['recycled_allocator_generation'],2)
        self.assertTrue(proof['closed_caller_only'])
        self.assertFalse(proof['production_default_changed'])
    def test_initial_claims_are_native_and_cover_all_ten_pages(self):
        rows=v7.boot_calls()
        self.assertEqual([r['function'] for r in rows[:2]],['f42','f42'])
        self.assertEqual([r['result'] for r in rows[:2]],[0,1])
        self.assertEqual([r['args'] for r in rows[2:12]],
            [['owner_v7_pool+'+str(i*4096),1,0] for i in range(10)])
        self.assertEqual(rows[-1]['result'],9)
    def test_each_owned_body_has_stale_refusal_and_real_reclaim(self):
        rows=v7.final_calls('native')
        self.assertEqual([r['args'][1] for r in rows if r['name'].startswith('reuse_')],[2]*8)
        self.assertEqual([r['result'] for r in rows if r['name'].startswith('stale_')],[9]*8)
        self.assertEqual(v7.final_calls('old-stack-target'),[])
        self.assertEqual(len(v7.final_calls('live-frame-root')),1)
        self.assertEqual(v7.final_calls('wrong-generation')[0]['args'][0],2)


class ActualLifetimeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v7.v5.configure(ROOT);cls.evidence=RetainedEvidence(EVIDENCE)
    def setUp(self):
        self.evidence.overrides.clear();self.addCleanup(self.evidence.overrides.clear)
        reader=mock.patch.object(v7,'read',side_effect=self.evidence.read)
        reader.start();self.addCleanup(reader.stop)
    def rows(self,case='native',machine='pc'):
        report=self.evidence.report
        built=next(b for b in report['builds'] if b['case']==case)
        record=copy.deepcopy(next(r for r in report['guest_attempts'] if r['case']==case and r['machine']==machine))
        return built,record
    def replay(self,built,record):
        executed=v7.execution(self.evidence.read(record['hardware_log']),built['binding'],record['snapshots'][0]['cpu'])
        return v7.physical(record['snapshots'],built['binding'],executed)
    def corrupt(self,built,record,phase,name,value):
        snapshot=next(r for r in record['snapshots'] if r['phase']==phase)
        dump=snapshot['dumps'][1];raw=bytearray(self.evidence.read(dump['file']))
        address=v7.v6.argument(name,built['binding']['symbols']);at=address-dump['address']
        if isinstance(value,int):value=struct.pack('<Q',value)
        raw[at:at+len(value)]=value;dump['file']=self.evidence.resign(dump['file'],bytes(raw))
    def test_all_eight_actual_guests_have_bounded_physical_outcomes(self):
        self.assertEqual(self.evidence.report['actual_guest_executions'],8)
        self.assertEqual(self.evidence.report['actual_compiler_executions'],20)
        for case in v7.CASES:
            for machine in ('pc','q35'):
                with self.subTest(case=case,machine=machine):
                    result=self.replay(*self.rows(case,machine))
                    self.assertEqual(result['reclaimed_body_pages'],8 if case=='native' else 0)
                    self.assertEqual(result['body_pages_reused_at_generation_2'],8 if case=='native' else 0)
                    self.assertFalse(result['original_unrelocated_v5_task_stacks_released_claimed'])
                    self.assertTrue(result['historical_address_observations_remain'])
                    self.assertFalse(result['global_alias_revocation_claimed'])
    def test_exact_source_closure_and_whole_native_provider(self):
        for row in self.evidence.report['sources'].values():
            relative=row['path'].removeprefix(self.evidence.root+'/repo/')
            self.assertNotEqual(relative,row['path'])
            self.assertEqual(self.evidence.read(row),(ROOT/relative).read_bytes())
        original=v7.v5.MODULES['test_x86_owner_current_frame_qemu'];elf=v7.v5.MODULES['virtio_blk_legacy_support'].elf
        for built in self.evidence.report['builds']:
            object_row=built['providers']['owner']['compilations'][0]['object']
            self.assertEqual(object_row['sha256'],v7.OBJECT_SHA256)
            native=original.native_object(self.evidence.read(object_row))[1]['data']
            image=elf(self.evidence.read(built['guest']));image32=elf(self.evidence.read(built['image']))
            self.assertEqual(v7.v5.bytes_at(image,built['binding']['native']['owner']['address'],len(native)),native)
            self.assertEqual(self.evidence.read(built['fixture']).decode(),
                v7.fixture_text((ROOT/v7.v6.FIXTURE).read_text(),built['case'],ROOT))
            v7.bind_observer(self.evidence.read(built['observer']),[image,image32])
    def test_bootstrap_input_cannot_be_host_preseeded(self):
        built,record=self.rows();self.corrupt(built,record,'pre','owner_v7_initial_ledger',1024)
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_each_native_claim_records_its_exact_full_ledger(self):
        for index in (0,4,9):
            built,record=self.rows();self.corrupt(built,record,'pre','owner_v7_claim_'+str(index)+'_ledger+'+str(index*8),1024)
            with self.subTest(index=index),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_retired_frame_or_registration_roots_cannot_survive_pre_reclaim(self):
        for name,value in [('task1_frame','task1_stack_top-160'),('owner_registration+64','task0_stack_top')]:
            built,record=self.rows();self.corrupt(built,record,'pre',name,v7.v6.argument(value,built['binding']['symbols']))
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_epoch_exhaustion_and_scheduler_generation_are_not_reset(self):
        for name,value in [('owner_epoch',0),('owner_epoch',6),('active_task',0),('active_task',9)]:
            built,record=self.rows();self.corrupt(built,record,'final',name,value)
            with self.subTest(name=name,value=value),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_all_eight_pages_are_zero_at_actual_pre_reuse_stop(self):
        for index in v7.BODY_PAGES:
            built,record=self.rows();self.corrupt(built,record,'scrub','owner_v7_pool+'+str(index*4096+512),1)
            with self.subTest(page=index),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_original_call_and_irq_records_are_scrubbed(self):
        for name in ('task0_stack_top-520','task0_stack_top-616','task1_stack_top-160'):
            built,record=self.rows();self.corrupt(built,record,'scrub',name,0xBAD0BAD0)
            with self.subTest(record=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_recycled_generation_must_be_free_before_reuse(self):
        for word in (1024,1025,1793,2049):
            built,record=self.rows();self.corrupt(built,record,'scrub','owner_v7_ledger',word)
            with self.subTest(word=word),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_actual_reuse_requires_generation_two_and_complete_new_contents(self):
        for name,value in [('owner_v7_ledger',1025),('owner_v7_reuse_8_ledger+64',2048),('task1_stack+4096',0)]:
            built,record=self.rows();self.corrupt(built,record,'final',name,value)
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_guard_pages_placeholders_and_unrelated_storage_remain_bound(self):
        for name in ('task0_stack_top','task1_stack_top+256','owner_v7_legacy_task0_stack',
                     'owner_v7_pool+245760','owner_v7_slab+128','owner_terminal_registration_after'):
            built,record=self.rows();self.corrupt(built,record,'final',name,0x1234)
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_control1_has_no_preexisting_return_record(self):
        built,record=self.rows();self.corrupt(built,record,'pre','owner_v7_control_stack_top-8',0x12345678)
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_incoming_gpr_observation_cannot_retain_an_old_stack_root(self):
        built,record=self.rows();self.corrupt(built,record,'final','owner_v7_incoming_gprs+64',
            built['binding']['symbols']['task0_stack_top']-520)
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_missed_finite_pause_is_not_inferred_from_final_dump(self):
        built,record=self.rows();snapshot=record['snapshots'][0]
        old=snapshot['cpu']['rip'];new=built['binding']['symbols']['owner_v7_pre_pause_end']
        snapshot['cpu']['rip']=new
        snapshot['cpu_text']=snapshot['cpu_text'].replace('RIP=%016x'%old,'RIP=%016x'%new)
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_final_reuse_dump_cannot_replace_the_scrub_snapshot(self):
        built,record=self.rows();scrub=record['snapshots'][1]['dumps'][1]
        scrub['file']=self.evidence.resign(scrub['file'],self.evidence.read(record['snapshots'][2]['dumps'][1]['file']))
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_final_cpu_cr3_and_fs_are_checked_again(self):
        for field in ('cr3','fs'):
            built,record=self.rows();snapshot=record['snapshots'][-1]
            if field=='cr3':
                old=snapshot['cpu']['cr3'];new=old+4096;snapshot['cpu']['cr3']=new
                snapshot['cpu_text']=snapshot['cpu_text'].replace('CR3=%016x'%old,'CR3=%016x'%new)
            else:
                old=built['binding']['symbols']['owner_v7_slab']
                snapshot['cpu_text'],count=re.subn(r'(^FS\s*=[0-9a-f]+\s+)%016x\b'%old,
                    lambda m:m[1]+'%016x'%(old+4096),snapshot['cpu_text'],count=1,flags=re.M|re.I)
                self.assertEqual(count,1)
            with self.subTest(field=field),self.assertRaises(ValueError):self.replay(built,record)
    def test_refused_generation_and_live_root_never_release_pages(self):
        for case in ('wrong-generation','live-frame-root'):
            built,record=self.rows(case);self.corrupt(built,record,'final','owner_v7_ledger',2048)
            with self.subTest(case=case),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_wrong_restore_stack_does_not_use_control1_or_touch_old_body(self):
        for name in ('owner_v7_control_stack_top-8','task0_stack_top-8'):
            built,record=self.rows('old-stack-target');self.corrupt(built,record,'final',name,1)
            with self.subTest(name=name),self.assertRaises(ValueError):self.replay(built,record)
            self.evidence.overrides.clear()
    def test_loaded_native_gate_byte_mutation_is_rejected(self):
        built,record=self.rows();dump=record['snapshots'][0]['dumps'][0]
        raw=bytearray(self.evidence.read(dump['file']))
        at=built['binding']['v7_wrappers']['f43']['body']-dump['address'];raw[at]^=1
        dump['file']=self.evidence.resign(dump['file'],bytes(raw))
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_missing_actual_native_recycler_body_is_rejected(self):
        built,record=self.rows();first=v7.v5.MODULES['x86_owner_terminal_evidence'];second=v7.v5.MODULES['x86_owner_terminal_release_evidence_v2']
        text,_=first.icount_retries(self.evidence.read(record['hardware_log']).decode(),built['binding']['points'])
        rows=second.records(text,built['binding']['points'])[0]
        gate=next(r for r in rows if r['boundary']=='v7-reclaim-call')
        row=next(r for r in rows if r['boundary']=='v7-f41-body' and r['log_offset']>gate['log_offset'])
        record['hardware_log']=self.evidence.resign(record['hardware_log'],(text[:row['log_offset']]+text[row['raw_end']:]).encode())
        with self.assertRaises(ValueError):self.replay(built,record)
    def test_raw_qmp_empty_ack_and_exact_integer_ids_are_required(self):
        trace=v7.v5.MODULES['x86_owner_current_frame_guest_evidence']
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


if __name__=='__main__':unittest.main()
