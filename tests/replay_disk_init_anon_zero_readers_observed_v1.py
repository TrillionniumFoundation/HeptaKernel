#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay every saved ordinary zero-reader return/root/guard without native loading."""
from __future__ import annotations
import argparse,contextlib,copy,ctypes,gzip,json,mmap,os,subprocess,sys
from pathlib import Path
from unittest import mock
if sys.flags.optimize or not __debug__:
    raise SystemExit('Saved observation replay requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_anon_zero_readers_observed_v1_support as s
SCHEMA='heptakernel.anon-zero-readers-observed-replay.v1'

def strict_json(raw):
    def pairs(items):
        value={}
        for key,item in items:
            s.require(key not in value,'Duplicate JSON key')
            value[key]=item
        return value
    return json.loads(raw,object_pairs_hook=pairs)

@contextlib.contextmanager
def no_native_execution():
    blocked=[]
    def deny(*args,**kwargs):
        blocked.append(True)
        raise AssertionError('Saved reader forbids native loading, subprocesses and fork/exec/spawn')
    with contextlib.ExitStack() as scope:
        for name in ('CDLL','PyDLL','CFUNCTYPE','PYFUNCTYPE'):
            scope.enter_context(mock.patch.object(ctypes,name,deny))
        for loader in (ctypes.cdll,ctypes.pydll):
            scope.enter_context(mock.patch.object(loader,'LoadLibrary',deny))
        for name in ('Popen','run','call','check_call','check_output'):
            scope.enter_context(mock.patch.object(subprocess,name,deny))
        for name in ('fork','forkpty','system','popen','posix_spawn','posix_spawnp',
                     'execl','execle','execlp','execlpe','execv','execve','execvp','execvpe',
                     'spawnl','spawnle','spawnlp','spawnlpe','spawnv','spawnve','spawnvp','spawnvpe'):
            if hasattr(os,name):scope.enter_context(mock.patch.object(os,name,deny))
        scope.enter_context(mock.patch.object(mmap,'mmap',deny))
        yield blocked

class Buffer:
    def __init__(self,data,address):
        self.data=bytearray(data);self.address=address
    def __bytes__(self):return bytes(self.data)
    def __len__(self):return len(self.data)

class Factory:
    def __init__(self,transport,length):self.transport=transport;self.length=length
    def from_buffer_copy(self,data):
        s.require(len(data)==self.length,'Original allocation size')
        group=self.transport.groups[self.transport.allocations]
        s.require(group['allocation']['bytes']==len(data),'Recorded allocation group extent')
        self.transport.allocations+=1
        return Buffer(data,group['allocation']['base'])

class ByteType:
    def __init__(self,transport):self.transport=transport
    def __mul__(self,length):return Factory(self.transport,length)

class RecordedBuffers:
    def __init__(self,groups):
        self.groups=groups;self.allocations=0;self.c_ubyte=ByteType(self)
    @staticmethod
    def addressof(owner):return owner.address

def decode_check(row,context,payloads,index):
    s.require(row['index']==index,'Original call order')
    s.same(row['arguments'],[context['pointer'],context['offset'],0 if context['size']==1 else 1],
           'Original callback scalar arguments')
    before=payloads.allocation(row['before'],context['capacity'])
    after=payloads.allocation(row['after'],context['capacity'])
    s.check_row(row,context,before,after,row['return_u64'])
    return before,after,row['return_u64']

class RecordedObserver:
    def __init__(self,trace,payloads):
        self.trace=trace;self.payloads=payloads;self.calls=0;self.samples={}
        self.roots=0;self.guards=0
    def __call__(self,pointer,offset,kind):
        frame=sys._getframe(1)
        s.require(frame.f_code.co_name=='execute','Original execute callback')
        context=dict(frame.f_locals)
        line=self.trace.readline()
        s.require(bool(line) and line.endswith('\n'),'Missing/truncated saved call')
        row=strict_json(line)
        before,after,returned=decode_check(row,context,self.payloads,self.calls)
        s.same(bytes(context['owner']),before,'Reconstructed buffer equals actual before observation')
        # Only the saved after bytes are supplied to the unchanged original check.
        context['owner'].data[:]=after
        label=('endpoint-' if context['endpoint'] else '')+('byte' if context['size']==1 else 'word')
        if label not in self.samples:
            clean={k:context[k] for k in ('capacity','size','offset','endpoint','pattern_index','payload','before','pointer')}
            self.samples[label]=(copy.deepcopy(row),clean)
        self.calls+=1;self.roots+=context['capacity'];self.guards+=64
        return returned

def check_acquisition(path,report,original_report_path):
    raw=Path(path).read_bytes();record=strict_json(raw)
    s.require(record['schema']=='heptakernel.zero-readers-observed-acquisition.v1','Acquisition schema')
    s.require(record['pty_stream']=='combined-stdout-stderr' and record['independent_stderr_observation'] is False,
              'PTY stream boundary')
    request=record['request'];launch=strict_json(record['launch']['content'][0]['text']);terminal=record['terminal']
    s.require(request['args'][:4]==['-I','-S','-B','tests/test_disk_init_anon_zero_readers_observed_v1.py'],
              'Actual ordinary helper CLI')
    s.require(request['args'][4:6]==['--original-report',original_report_path],'Actual existing helper report')
    s.require(request['args'][6]=='--output' and len(request['args'])==8,'Actual fresh output argument')
    s.require(launch['session_id']==terminal['session_id'],'Native PTY identity')
    status=terminal['status']
    s.require(status['state']=='exited' and status['exit_code']==0 and status['output_complete'] is True and
              status['capture_error'] is None,'Actual native process completion')
    s.require(status['pid']==launch['status']['pid'] and status['boot']==launch['status']['boot'],'Actual native process identity')
    data=bytes.fromhex(terminal['bytes_hex'])
    s.require(terminal['offset']==0 and terminal['next_offset']==terminal['available_end']==len(data),'Complete PTY extent')
    s.require(terminal['output_complete'] is True and terminal['truncated_before_offset'] is False and
              terminal['text_is_lossy'] is False and terminal['utf8_pending'] is False,'Complete PTY capture')
    s.require(status['bytes_seen']==status['bytes_stored']==len(data),'Actual PTY byte counts')
    s.require(s.sha(data)==terminal['chunk_sha256'] and data.decode()==terminal['text'],'Actual PTY raw/text identity')
    expected=dict(status='PASS',actual_native_calls=32580,per_call_records=32580,complete_zero_entry_calls=0,
                  new_HIA_compilations=0,guest_executions=0,report=request['args'][7]+'/report.json')
    s.same(strict_json(data),expected,'Actual original CLI result')
    return dict(bytes=len(raw),sha256=s.sha(raw),actual_original_processes=1,
                combined_PTY_complete=True,separate_stderr_observed=False,native_execution_repeated=False)

def controls(report,material,payloads,samples):
    passed=[];rejected=[]
    def fail(label,action):
        caught=False
        try:action()
        except (AssertionError,ValueError):caught=True
        s.require(caught,'Corrupted saved evidence was accepted: '+label)
        rejected.append(label)
    for name,(row,context) in samples.items():
        decode_check(copy.deepcopy(row),context,payloads,row['index']);passed.append(name)
    s.same(set(passed),{'byte','word','endpoint-byte','endpoint-word'},'Four unchanged control classes')
    original,context=samples['byte']
    def edit(label,change):
        def action():
            row=copy.deepcopy(original);change(row)
            decode_check(row,context,payloads,original['index'])
        fail(label,action)
    edit('byte-return',lambda row:row.__setitem__('return_u64',row['return_u64']^1))
    word,wctx=samples['word']
    def word_return():
        row=copy.deepcopy(word);row['return_u64']^=1<<63
        decode_check(row,wctx,payloads,word['index'])
    fail('full-width-word-return',word_return)
    edit('call-order',lambda row:row.__setitem__('index',row['index']+1))
    edit('original-offset',lambda row:row['case'].__setitem__('offset',row['case']['offset']+1))
    edit('endpoint-label',lambda row:row['case'].__setitem__('endpoint',not row['case']['endpoint']))
    edit('backing-capacity',lambda row:row['case'].__setitem__('capacity',row['case']['capacity']+1))
    edit('scalar-dispatch-kind',lambda row:row['arguments'].__setitem__(2,row['arguments'][2]^1))
    def damaged_bytes(label,phase,offset):
        def action():
            row=copy.deepcopy(original);values=dict(payloads.values)
            raw=bytearray(payloads.get(row[phase]['allocation']));raw[offset]^=1
            pieces=s.split_allocation(bytes(raw),context['capacity'])
            refs={}
            for key,data in pieces.items():
                digest=s.sha(data);values[digest]=data;refs[key]=digest
            row[phase]=refs
            altered=object.__new__(s.PayloadReader);altered.values=values;altered.used=set()
            decode_check(row,context,altered,original['index'])
        fail(label,action)
    damaged_bytes('actual-before-root','before',32)
    damaged_bytes('actual-after-root','after',32)
    damaged_bytes('resident-prefix-guard','after',0)
    damaged_bytes('resident-suffix-guard','after',context['capacity']+32)
    edit('missing-complete-root',lambda row:row['after'].pop('root'))
    fail('duplicate-JSON-key',lambda:strict_json('{"index":0,"index":1}'))
    def bad_object():
        modified=dict(material);raw=bytearray(modified['helper_object']);raw[-1]^=1
        modified['helper_object']=bytes(raw);s.helper_binding(modified)
    fail('helper-object-identity',bad_object)
    def bad_count():
        modified=copy.deepcopy(report);modified['per_call_records']-=1;s.validate_scope(modified)
    fail('missing-per-call-record-count',bad_count)
    def bad_scope():
        modified=copy.deepcopy(report);modified['complete_zero_entry_calls']=1;s.validate_scope(modified)
    fail('invented-full-zero-owner-execution',bad_scope)
    s.require(len(rejected)==16,'Sixteen distinct evidence controls')
    return dict(unmodified_controls_accepted=passed,altered_evidence_rejected=rejected,
                rejected_count=len(rejected),original_files_mutated=False,new_native_calls=0)

def verify_run(directory,acquisition_path,enable_controls):
    directory=Path(directory).resolve()
    report_raw=(directory/'report.json').read_bytes();report=strict_json(report_raw)
    s.validate_scope(report)
    s.require(report['original_aggregate_run_relabelled'] is False and
        report['returned_values_observed_before_oracle_assertions'] is True and
        report['roots_and_guards_read_from_actual_allocation_before_and_after'] is True,'Actual observation provenance')
    s.require(report['hardware_readonly_pages_claimed'] is False,'Host buffers are semantically readonly')
    files=s.verify_files(directory,report);material=s.read_material(directory,report)
    binding,elf=s.helper_binding(material);s.same(report['helper_binding'],binding,'Exact ordinary helper binding')
    s.same(report['schedule_binding'],s.schedule_binding(material['original_test']),'Unchanged original loop/oracle AST')
    for name,row in report['original_identities'].items():
        raw=material[name];s.require(row['bytes']==len(raw) and row['sha256']==s.sha(raw),'Original input identity')
    for name,row in report['source_inputs'].items():
        s.relative_name(name);raw=(directory/'inputs'/name).read_bytes()
        s.require(len(raw)==row['bytes'] and s.sha(raw)==row['sha256'],'Original companion source snapshot')
        if name=='tests/disk_init_anon_zero_readers_observed_v1_support.py':
            s.same(raw,Path(s.__file__).read_bytes(),'Frozen replay support source')
    expected_loaded=dict(complete_text_bytes=1427,before_sha256=binding['native_text_sha256'],
        after_sha256=binding['native_text_sha256'],sealed_memfd_load=True,linux_memfd_seals=15)
    s.same(report['loaded_helper'],expected_loaded,'Original actual loaded-text observations')
    s.same(report['loader_events'],[dict(event='ctypes.dlopen',selected_helper=True)],'Only original ordinary helper load')
    payloads=s.PayloadReader(directory,report)
    s.relative_name(report['trace'])
    buffers=RecordedBuffers(report['allocation_groups'])
    with gzip.open(directory/report['trace'],'rt',encoding='utf-8') as trace:
        replay=RecordedObserver(trace,payloads)
        counts,cases=s.run_schedule(material['original_test'],buffers,replay)
        s.require(trace.read()=='','No extra saved calls')
    s.same(counts,s.COUNTS,'Exact regenerated original counters')
    s.same(cases,report['original_cases'],'Exact four original aggregate cases')
    s.same(cases,strict_json(material['original_report'])['cases'],'Original schedule group ordering')
    s.require(replay.calls==32580 and buffers.allocations==len(report['allocation_groups'])==4,'All original entries replayed')
    s.require(replay.roots==132471936 and replay.guards==2085120,'Full per-call observed byte counts')
    s.same(payloads.used,set(payloads.values),'Complete exact referenced payload inventory')
    provenance=check_acquisition(acquisition_path,report,report['original_identities']['original_report']['path'])
    altered=controls(report,material,payloads,replay.samples) if enable_controls else None
    s.same(s.file_manifest(directory),report['files'],'Every retained file unchanged after replay')
    return dict(schema=SCHEMA,status='PASS',mode='saved-observations-only',
        input_report=dict(bytes=len(report_raw),sha256=s.sha(report_raw)),
        acquisition=provenance,helper_binding=binding,schedule_binding=report['schedule_binding'],
        actual_prior_native_calls=32580,saved_per_call_records_replayed=32580,
        saved_returns_replayed=32580,saved_before_root_bytes_checked=replay.roots,
        saved_after_root_bytes_checked=replay.roots,
        saved_before_guard_bytes_checked=replay.guards,saved_after_guard_bytes_checked=replay.guards,
        original_counters=counts,original_cases=cases,unique_complete_payloads=len(payloads.values),
        manifest_checks=files,controls=altered,same_original_schedule_and_oracle=True,
        new_independent_oracle_claimed=False,pure_Python_recorded_buffer_transport=True,
        original_helper_library_loaded_by_replay=False,new_native_calls=0,new_HIA_compilations=0,
        complete_zero_entry_calls=0,page_zero_operations=0,control_register_or_msr_accesses=0,
        actual_guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,
        original_aggregate_run_relabelled=False,full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--acquisition',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--controls',action='store_true')
    args=parser.parse_args()
    s.require(args.output.is_absolute() and not args.output.exists(),'Fresh absolute replay output')
    snapshot=args.output.with_suffix('.reader.py')
    s.require(not snapshot.exists(),'Fresh reader source snapshot')
    snapshot.write_bytes(Path(__file__).read_bytes())
    result=dict(schema=SCHEMA,status='FAIL',new_native_calls=0)
    try:
        with no_native_execution() as blocked:
            result=verify_run(args.run,args.acquisition,args.controls)
            s.require(not blocked,'No native requests during positive saved replay')
            if args.controls:
                guards=[]
                for name,action in (
                    ('native-library-loading',lambda:ctypes.CDLL('saved-reader-must-not-load')),
                    ('child-process-launch',lambda:subprocess.run([sys.executable,'-c','raise SystemExit(9)']))):
                    caught=False
                    try:action()
                    except AssertionError:caught=True
                    s.require(caught,'Execution guard failed');guards.append(dict(name=name,blocked=True))
                s.require(len(blocked)==2,'Exactly two denied execution probes')
                result['execution_guard_controls']=guards
        result['reader']=s.identity(Path(__file__).resolve());result['reader_snapshot']=s.identity(snapshot)
        s.require(result['reader']['sha256']==result['reader_snapshot']['sha256'],'Exact reader snapshot')
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        args.output.write_bytes(s.json_bytes(result))
    print(json.dumps(dict(status=result['status'],saved_per_call_records=32580,new_native_calls=0,
        altered_evidence_rejections=0 if not args.controls else result['controls']['rejected_count'],
        complete_zero_entry_calls=0,report=str(args.output)),sort_keys=True))
if __name__=='__main__':main()
