#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded refusal tests for saved-path completion; no native or guest calls."""
from __future__ import annotations
import copy,importlib.util,json,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
if sys.flags.optimize or not __debug__:raise SystemExit('Saved completion tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
RUNNER=ROOT/'tools/complete_disk_init_owned_path_evidence.py'
spec=importlib.util.spec_from_file_location('_owned_path_saved_completion_test_subject',RUNNER)
assert spec is not None and spec.loader is not None
subject=importlib.util.module_from_spec(spec);spec.loader.exec_module(subject)


class QMPFixture:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir()
        self.pages=[0x10000+i*4096 for i in range(6)]
        self.symbols={'runtime_state':0x4000};self.cpu={'cpl':3,'rax':0xffffffffffffffff,'rip':0x40000100}
        self.support=types.SimpleNamespace(cpu_registers=json.loads,DONE_OFFSET=8,COUNTER_OFFSET=16,
            data_word_address=lambda pages,offset:0x7000+offset,
            pmm_observer=types.SimpleNamespace(predict_user_pages=lambda *args:self.pages))
        self.time=100;self.sequence=0;self.records=[]
        self.add('greeting',{'QMP':{'version':{'qemu':{'major':10,'minor':0,'micro':13}},'capabilities':['oob']}})
        self.command('qmp_capabilities',{})
        roots={}
        for index,name in enumerate(('low-memory','extra-metadata','boot-request','boot-work')):
            path=self.root/'user-memory-prediction'/(name+'.bin');path.parent.mkdir(exist_ok=True)
            path.write_bytes(('loader-'+name).encode());address=0x8000+index*4096
            roots[name]={'address':address,'bytes':path.stat().st_size,'file':subject.identity(path),'monitor_response':''}
            self.command('human-monitor-command','',f'pmemsave 0x{address:x} {path.stat().st_size} "{path}"')
        self.prediction=dict(physical_pages=self.pages,inputs=roots,
            from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False,
            physical_frame_contents_used_for_prediction=False)
        self.save_prediction()
        values=[0]*32;values[2]=11;values[13]=1
        self.command('human-monitor-command',self.physical_text(values),'xp /32gx 0x4000')
        self.command('human-monitor-command',self.physical_text([0xffffffffffffffff]),'xp /1gx 0x7008')
        self.command('human-monitor-command',self.physical_text([33]),'xp /1gx 0x7010')
        self.command('stop',{})
        cpu=(json.dumps(self.cpu)+'\r\n').encode();(self.root/'cpu-registers.txt').write_bytes(cpu)
        self.command('human-monitor-command',cpu.decode(),'info registers')
        self.command('query-status',{'running':False,'singlestep':False,'status':'paused'})
        (self.root/'pic-registers.txt').write_bytes(b'PIC snapshot\r\n')
        self.command('human-monitor-command','PIC snapshot\r\n','info pic')
        stopped=self.time+1
        path=self.root/'kernel-memory.bin';path.write_bytes(b'complete-kernel-memory')
        dump=dict(address=0x100000,bytes=path.stat().st_size,file=subject.identity(path),monitor_response='')
        self.command('human-monitor-command','',f'pmemsave 0x100000 {path.stat().st_size} "{path}"')
        self.command('quit',{},shutdown=True)
        machine=dict(started_monotonic_ns=1,finished_monotonic_ns=self.time+10,stopped_monotonic_ns=stopped,
            cpu_registers_snapshot=subject.identity(self.root/'cpu-registers.txt'),
            pic_registers_snapshot=subject.identity(self.root/'pic-registers.txt'),cpu=self.cpu.copy(),
            live_user_observed_at_cpl3=True,live_user_stop_retries=0,dumps={'kernel-memory':dump})
        self.row=dict(machine=machine,program=dict(token=0xffffffffffffffff,actual_syscall_goal=33))
        self.save()

    @staticmethod
    def physical_text(values):return '0000000000000000: '+' '.join(f'0x{x:016x}' for x in values)+'\r\n'

    def add(self,kind,value):
        self.time+=10;self.records.append(dict(kind=kind,value=value,monotonic_ns=self.time))

    def command(self,name,result,text=None,shutdown=False):
        self.sequence+=1;request=dict(execute=name,id=self.sequence)
        if text is not None:request['arguments']={'command-line':text}
        self.add('request',request)
        if shutdown:self.add('response',{'event':'SHUTDOWN','data':{'guest':False,'reason':'host-qmp-quit'}})
        self.add('response',{'id':self.sequence,'return':result})

    def request(self,name):
        return next(r['value'] for r in self.records if r['kind']=='request' and
            (r['value']['execute']==name or r['value'].get('arguments',{}).get('command-line')==name))

    def response(self,name):
        request=self.request(name)
        return next(r['value'] for r in self.records if r['kind']=='response' and r['value'].get('id')==request['id'])

    def save_prediction(self):
        (self.root/'user-memory-prediction/prediction.json').write_text(json.dumps(self.prediction))

    def save(self):
        (self.root/'qmp.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in self.records))
        (self.root/'machine.json').write_text(json.dumps(self.row['machine']))

    def verify(self):
        self.save();return subject.verify_qmp(self.root,self.row,self.support,self.symbols,self.pages)


class QMPRefusals(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='owned-path-saved-qmp-');self.addCleanup(self.temp.cleanup)
        self.f=QMPFixture(Path(self.temp.name)/'case')

    def test_complete_readonly_trace_and_full_u64_token(self):
        result=self.f.verify()
        self.assertEqual(result['status'],'PASS');self.assertEqual(result['final_dump_commands'],1)
        self.assertEqual(result['new_qmp_commands'],0)

    def test_nonreadonly_monitor_command_rejected(self):
        self.f.request('info pic')['arguments']['command-line']='set $rax=0'
        with self.assertRaisesRegex(AssertionError,'non-readonly HMP'):self.f.verify()

    def test_unrelated_qmp_command_rejected(self):
        self.f.request('query-status')['execute']='system_reset'
        with self.assertRaisesRegex(AssertionError,'non-readonly QMP'):self.f.verify()

    def test_response_id_must_be_an_actual_integer(self):
        for value in (True,1.0):
            with self.subTest(value=value):
                self.f.response('qmp_capabilities')['id']=value
                with self.assertRaises(AssertionError):self.f.verify()

    def test_mismatched_response_id_rejected(self):
        self.f.response('query-status')['id']+=100
        with self.assertRaises(AssertionError):self.f.verify()

    def test_missing_response_rejected(self):
        wanted=self.f.request('quit')['id']
        self.f.records=[r for r in self.f.records if not(r['kind']=='response' and r['value'].get('id')==wanted)]
        with self.assertRaises(AssertionError):self.f.verify()

    def test_qmp_error_instead_of_success_rejected(self):
        response=self.f.response('query-status');response.pop('return');response['error']={'class':'GenericError'}
        with self.assertRaises(AssertionError):self.f.verify()

    def test_wrong_qemu_version_rejected(self):
        self.f.records[0]['value']['QMP']['version']['qemu']['micro']=12
        with self.assertRaises(AssertionError):self.f.verify()

    def test_nonmonotonic_transcript_rejected(self):
        self.f.records[-1]['monotonic_ns']=1
        with self.assertRaises(AssertionError):self.f.verify()

    def test_running_machine_after_stop_rejected(self):
        self.f.response('query-status')['return']['running']=True
        with self.assertRaises(AssertionError):self.f.verify()

    def test_cpu_record_must_match_reparsed_snapshot(self):
        self.f.row['machine']['cpu']['rax']=0
        with self.assertRaises(AssertionError):self.f.verify()

    def test_snapshot_bytes_must_match_qmp_return(self):
        path=self.f.root/'cpu-registers.txt';path.write_bytes(b'changed snapshot')
        self.f.row['machine']['cpu_registers_snapshot']=subject.identity(path)
        with self.assertRaises(AssertionError):self.f.verify()

    def test_final_dump_bytes_must_match_identity(self):
        (self.f.root/'kernel-memory.bin').write_bytes(b'changed memory')
        with self.assertRaises(AssertionError):self.f.verify()

    def test_final_dump_address_must_match_command(self):
        self.f.row['machine']['dumps']['kernel-memory']['address']+=4096
        with self.assertRaises(AssertionError):self.f.verify()

    def test_missing_dump_command_rejected(self):
        path=self.f.root/'extra.bin';path.write_bytes(b'extra')
        self.f.row['machine']['dumps']['extra']=dict(address=0x200000,bytes=5,file=subject.identity(path),monitor_response='')
        with self.assertRaises(AssertionError):self.f.verify()

    def test_predicted_pages_must_match_independent_allocator(self):
        self.f.support.pmm_observer.predict_user_pages=lambda *args:[0]*6
        with self.assertRaises(AssertionError):self.f.verify()

    def test_prediction_dump_must_match_qmp(self):
        self.f.prediction['inputs']['boot-work']['address']+=8;self.f.save_prediction()
        with self.assertRaises(AssertionError):self.f.verify()

    def test_guest_initiated_shutdown_rejected(self):
        next(r['value'] for r in self.f.records if r['value'].get('event')=='SHUTDOWN')['data']['guest']=True
        with self.assertRaises(AssertionError):self.f.verify()

    def test_completion_token_must_be_observed_before_stop(self):
        self.f.response('xp /1gx 0x7008')['return']=self.f.physical_text([0])
        with self.assertRaises(AssertionError):self.f.verify()

    def test_call_count_must_be_observed_before_stop(self):
        self.f.response('xp /1gx 0x7010')['return']=self.f.physical_text([32])
        with self.assertRaises(AssertionError):self.f.verify()

    def test_runtime_failure_cannot_be_called_user_pause(self):
        values=[0]*32;values[2]=11;values[13]=1;values[15]=1
        self.f.response('xp /32gx 0x4000')['return']=self.f.physical_text(values)
        with self.assertRaises(AssertionError):self.f.verify()


class EvidenceBoundaries(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='owned-path-saved-evidence-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.saved=self.root/'report.json';self.binding=self.root/'binding.json';self.image=self.root/'guest32.elf'
        self.saved.write_text('{"status":"FAIL"}');self.binding.write_text('{"status":"FAIL"}');self.image.write_bytes(b'original image')
        refs={}
        for label,path in (('consumer',self.saved),('wrapper',self.binding)):
            row=subject.identity(path);refs[label]=dict(path=row['path'],sha256=row['sha256'],status='FAIL',error=None)
        self.interruption=dict(schema='heptakernel.owned-path-r2-external-interruption.v1',status='RECORDED',
            whole_campaign_qualified=False,job='original-job',process_status=dict(state='cancelled',cancelled=True,
                exit_code=-15,timed_out=False,output_complete=True,job_id='original-job',launch_nonce='original-nonce'),
            cancel_request=dict(job_id='original-job',launch_nonce='original-nonce'),
            actor_not_identified_by_request=True,reports=refs,image_intact=True,image=subject.identity(self.image))

    def test_cancelled_history_is_retained_as_unqualified(self):
        result=subject.validate_interruption(self.interruption,self.saved,self.binding)
        self.assertFalse(result['original_campaign_qualified']);self.assertTrue(result['cancelled'])

    def test_original_report_cannot_be_changed_to_pass(self):
        self.saved.write_text('{"status":"PASS"}')
        with self.assertRaisesRegex(AssertionError,'interrupted receipt identity'):
            subject.validate_interruption(self.interruption,self.saved,self.binding)

    def test_different_binding_rejected(self):
        self.binding.write_text('{"status":"FAIL","extra":true}')
        with self.assertRaises(AssertionError):subject.validate_interruption(self.interruption,self.saved,self.binding)

    def test_cancellation_cannot_be_reclassified_as_timeout_or_success(self):
        for mutation in ({'timed_out':True},{'cancelled':False},{'exit_code':0},{'output_complete':False}):
            with self.subTest(mutation=mutation):
                value=copy.deepcopy(self.interruption);value['process_status'].update(mutation)
                with self.assertRaises(AssertionError):subject.validate_interruption(value,self.saved,self.binding)

    def test_nonce_or_job_mismatch_rejected(self):
        for mutation in ({'job_id':'other-job'},{'launch_nonce':'other-nonce'}):
            with self.subTest(mutation=mutation):
                value=copy.deepcopy(self.interruption);value['cancel_request'].update(mutation)
                with self.assertRaises(AssertionError):subject.validate_interruption(value,self.saved,self.binding)

    def test_missing_original_image_rejected(self):
        self.image.unlink()
        with self.assertRaises(FileNotFoundError):subject.validate_interruption(self.interruption,self.saved,self.binding)

    def test_same_size_image_mutation_rejected(self):
        raw=self.image.read_bytes();self.image.write_bytes(bytes([raw[0]^1])+raw[1:])
        with self.assertRaises(AssertionError):subject.validate_interruption(self.interruption,self.saved,self.binding)

    def test_complete_inventory_detects_added_and_changed_evidence(self):
        original=subject.inventory(self.root);self.saved.write_text('{"status":"FAIL","changed":1}')
        self.assertNotEqual(subject.inventory(self.root),original)
        self.saved.write_text('{"status":"FAIL"}');(self.root/'extra').write_bytes(b'new')
        self.assertNotEqual(subject.inventory(self.root),original)

    def test_inventory_refuses_symlinked_evidence(self):
        (self.root/'linked').symlink_to(self.saved)
        with self.assertRaisesRegex(AssertionError,'symlink'):subject.inventory(self.root)

class ObserverReplay(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='owned-path-saved-observer-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.old=self.root/'old';self.case=self.old/'pc-c';self.case.mkdir(parents=True)
        self.new=self.root/'new';self.pages=[0x10000+i*4096 for i in range(6)]
        self.files={'expected-calls.json':b'[{"call":1}]\n','expected-memory.json':b'{"all_roots":"full"}\n',
            'observations.json':b'{"status":"PASS","complete":true}\n'}
        for name,raw in self.files.items():(self.case/name).write_bytes(raw)
        for name in ('debug.log','hardware.log'):(self.case/name).write_bytes(b'')
        self.loader=dict(rows=[['loader']],modules=[])
        self.initial=dict(metadata=b'independent allocator metadata')
        self.claimed=dict(physical_pages=self.pages)
        self.predicted={'vm':types.SimpleNamespace(contents={})}
        from hashlib import sha256
        self.sha=lambda raw:sha256(raw).hexdigest()
        machine=dict(user_memory_dump_prediction=dict(physical_pages=self.pages,bytes=24576,
                from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False),
            owned_stat_page_prediction=dict(initial_frames=self.pages,anonymous_frames=[],
                actual_loader_rows=self.loader['rows'],actual_loader_modules=[],
                original_metadata_sha256=self.sha(self.initial['metadata']),from_requests_and_independent_allocator=True,
                from_native_reply_or_page_tables=False,includes_freed_pages_with_retained_contents=True))
        self.row=dict(case=dict(name='pc-c'),machine=machine,fixture={},module=None,
            observations={'status':'PASS','complete':True})
        (self.case/'report.json').write_text(json.dumps(self.row))
        self.calls=0;self.change_result=False;self.change_file=None;self.result_override=None
        self.consumer=types.SimpleNamespace(sha=self.sha,support=object(),
            predictions=lambda *args:(self.loader,self.initial,self.claimed,self.predicted),observe=self.observe)
        self.built={'physical_binding':{'symbols':{}}}

    def observe(self,output,built,fixture,machine,module):
        self.calls+=1
        assert output==self.new and not output.is_relative_to(self.old) and module is None
        for name,raw in self.files.items():
            (output/name).write_bytes(raw+(b' ' if self.change_file==name else b''))
        result=dict(self.row['observations'] if self.result_override is None else self.result_override)
        if self.change_result:result['complete']=False
        return result

    def replay(self):
        with patch.object(subject,'verify_launch',return_value={'status':'PASS'}),\
             patch.object(subject,'verify_program',return_value={'status':'PASS'}),\
             patch.object(subject,'verify_qmp',return_value={'status':'PASS'}):
            return subject.replay_case(self.new,self.old,self.row,{},self.built,self.consumer)

    def test_original_observer_is_called_and_old_files_remain_unchanged(self):
        before=subject.inventory(self.old)
        result=self.replay()
        self.assertEqual(self.calls,1);self.assertEqual(result['status'],'PASS')
        self.assertEqual(result['new_guest_boots'],0);self.assertEqual(result['new_syscall_executions'],0)
        self.assertEqual(subject.inventory(self.old),before)
        self.assertEqual(set(result['replayed_outputs']),set(self.files))

    def test_old_pass_label_does_not_replace_actual_observer_replay(self):
        self.change_result=True
        with self.assertRaises(AssertionError):self.replay()
        self.assertEqual(self.calls,1)

    def test_complete_generated_bytes_are_compared(self):
        self.change_file='expected-memory.json'
        with self.assertRaisesRegex(AssertionError,'complete observer replay differs'):self.replay()

    def test_allocator_expectation_cannot_come_from_old_claim(self):
        self.claimed['physical_pages']=[0]*6
        with self.assertRaises(AssertionError):self.replay()
        self.assertEqual(self.calls,0)

    def save_row(self):
        (self.case/'report.json').write_text(json.dumps(self.row))
        self.files['observations.json']=(json.dumps(self.row['observations'],sort_keys=True,indent=2)+'\n').encode()
        (self.case/'observations.json').write_bytes(self.files['observations.json'])

    def test_loader_tuple_rows_replay_saved_json_lists(self):
        self.loader['rows']=[('loader',)]
        self.assertEqual(self.replay()['status'],'PASS')
        self.assertEqual(self.calls,1)

    def test_original_observer_tuple_rows_keep_exact_full_width_integers(self):
        values=[(1<<64)-1,(1<<63)+1,(1<<53)+1]
        self.row['observations']['registers']=[values]
        self.save_row()
        self.result_override=dict(self.row['observations'],registers=[tuple(values)])
        self.assertEqual(self.replay()['status'],'PASS')
        self.assertEqual(self.calls,1)
        self.assertIn(str((1<<64)-1).encode(),(self.new/'observations.json').read_bytes())

    def test_observer_full_width_integer_change_is_rejected(self):
        values=[(1<<64)-1,(1<<53)+1]
        self.row['observations']['registers']=[values]
        self.save_row()
        self.result_override=dict(self.row['observations'],registers=[((1<<64)-2,(1<<53)+1)])
        with self.assertRaises(AssertionError):self.replay()
        self.assertEqual(self.calls,1)

    def test_observer_boolean_and_integer_are_distinct(self):
        self.result_override=dict(self.row['observations'],complete=1)
        with self.assertRaises(AssertionError):self.replay()
        self.assertEqual(self.calls,1)

    def test_allocator_boolean_and_integer_are_distinct(self):
        self.row['machine']['owned_stat_page_prediction']['from_requests_and_independent_allocator']=1
        self.save_row()
        with self.assertRaises(AssertionError):self.replay()
        self.assertEqual(self.calls,0)


class AggregateAndEntrypoint(unittest.TestCase):
    def rows(self):
        result=[]
        for board,variant in sorted(subject.EXPECTED_CASES):
            observations={name:1 for name in subject.TOTAL_FIELDS}
            observations['actual_syscalls']=observations['completed_returns']=33 if variant=='c' else 28
            result.append(dict(case=dict(board=board,variant=variant),observations=observations))
        return result

    def consumer(self):
        return types.SimpleNamespace(oracle=types.SimpleNamespace(plan=lambda v:[None]*(33 if v=='c' else 28)))

    def test_four_saved_cases_aggregate_to_122_historical_returns(self):
        self.assertEqual(subject.aggregate(self.rows(),self.consumer())['completed_returns'],122)

    def test_missing_board_or_variant_rejected(self):
        rows=self.rows();rows[-1]=copy.deepcopy(rows[0])
        with self.assertRaises(AssertionError):subject.aggregate(rows,self.consumer())

    def test_changed_full_width_call_count_rejected(self):
        rows=self.rows();rows[0]['observations']['actual_syscalls']+=1<<32
        with self.assertRaises(AssertionError):subject.aggregate(rows,self.consumer())

    def test_required_path_and_output_boundaries_cannot_be_dropped(self):
        for field in ('owned_pathname_calls','pathname_short_captures','partial_metadata_transfers',
                'zero_prefix_refusals','noncontiguous_two_segment_transfers'):
            with self.subTest(field=field):
                rows=self.rows()
                for row in rows:row['observations'][field]=0
                with self.assertRaises(AssertionError):subject.aggregate(rows,self.consumer())

    def test_optimized_python_refuses_before_loading_receipts(self):
        for option in ('-O','-OO'):
            with self.subTest(option=option):
                result=subprocess.run([sys.executable,'-I','-S','-B',option,str(RUNNER),'--help'],
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b'Saved evidence completion requires assertions',result.stderr)


if __name__=='__main__':unittest.main()
