#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute ordinary configuration exports with durable failure-boundary evidence."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path
import signal
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('native configuration checks require assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_shared_config_v2_build_support as build
import test_disk_init_shared_config_v2 as reference

SCHEMA='heptakernel.disk-init-shared-config-native-execution.v2'
JOURNAL_SCHEMA='heptakernel.ordinary-call-journal.v1'
SIZES=(65600,8,32)
EXPORTS={'adapter':build.EXPORT,'provider':build.PROVIDER}
MAX=(1<<64)-1
DEADLINE=15
CAMPAIGN_DEADLINE=600
PROCESS_GUARD=None

def expected(role,before,declared):
    if tuple(declared)!=SIZES:return reference.EINVAL,tuple(before)
    assert tuple(map(len,before))==SIZES
    return (reference.wanted if role=='adapter' else reference.original_expected)(before)

def arm():
    signal.signal(signal.SIGALRM,signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM})
    signal.alarm(DEADLINE)

class Journal:
    """Single-writer, fsynced plain JSONL; independent of gzip trace completion."""
    def __init__(self,path,metadata):
        self.path=Path(path);self.sequence=0;self.previous=None
        self.path.parent.mkdir(parents=True,exist_ok=True)
        descriptor=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.close(descriptor)
        self.append(dict(kind='journal_header',schema=JOURNAL_SCHEMA,metadata=metadata))
        directory=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    def append(self,event):
        assert 'sequence' not in event and 'previous_sha256' not in event
        row=dict(event,sequence=self.sequence,previous_sha256=self.previous)
        raw=(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()
        descriptor=os.open(self.path,os.O_WRONLY|os.O_APPEND)
        try:
            offset=0
            while offset<len(raw):
                written=os.write(descriptor,raw[offset:]);assert written>0
                offset+=written
            os.fsync(descriptor)
        finally:os.close(descriptor)
        self.sequence+=1;self.previous=build.sha(raw)

class Buffer:
    def __init__(self,raw):
        self.length=len(raw);self.left=67;self.right=61
        self.storage=C.create_string_buffer(self.left+self.length+self.right)
        self.pointer=C.addressof(self.storage)+self.left
        C.memset(C.addressof(self.storage),0xa7,len(self.storage))
        if raw:C.memmove(self.pointer,raw,len(raw))
    def observe(self):
        full=bytes(self.storage)
        left=full[:self.left];right=full[self.left+self.length:]
        return dict(readable=True,payload_hex=full[self.left:self.left+self.length].hex(),
            left_canary_hex=left.hex(),right_canary_hex=right.hex(),
            canaries_intact=left==b'\xa7'*self.left and right==b'\xa7'*self.right)
    def checked(self):
        row=self.observe();assert row['canaries_intact']
        return bytes.fromhex(row['payload_hex'])
    def replace(self,offset,raw):
        assert 0<=offset<=offset+len(raw)<=self.length
        C.memmove(self.pointer+offset,raw,len(raw))

def functions(module):
    library=C.CDLL(module['library']['path'],mode=os.RTLD_LOCAL|os.RTLD_NOW)
    result={}
    for role,name in EXPORTS.items():
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        result[role]=function
    return library,result

def record(case_id,role,before,observations,declared,status,wanted,**extra):
    expected_status,expected_after=wanted
    after=tuple(bytes.fromhex(row['payload_hex']) if row['readable'] else None for row in observations)
    readable=all(row['readable'] for row in observations)
    intact=readable and all(row['canaries_intact'] for row in observations)
    matches=readable and (status,after)==wanted
    return dict(kind='native_call',id=case_id,role=role,export=EXPORTS[role],
        declared_lengths=[str(value) for value in declared],actual_root_bytes=list(map(len,before)),
        return_u64=str(status),expected_return_u64=str(expected_status),
        before=[raw.hex() for raw in before],after=[raw.hex() if raw is not None else None for raw in after],
        before_sha256=[build.sha(raw) for raw in before],
        after_sha256=[build.sha(raw) if raw is not None else None for raw in after],
        expected_after_sha256=[build.sha(raw) for raw in expected_after],
        root_observations=[{key:value for key,value in row.items() if key!='payload_hex'} for row in observations],
        observation_complete=intact,all_roots_readable=readable,canaries_intact=intact,
        matches_reference=matches,complete_refusal_preserved=readable and (not status or after==before),
        deadline_seconds=DEADLINE,**extra)

def execute_observed(journal,function,role,case_id,call_key,before,declared,arguments,buffers,**extra):
    wanted=expected(role,before,declared)
    journal.append(dict(kind='attempted',call_key=call_key,id=case_id,role=role,export=EXPORTS[role],
        declared_lengths=[str(value) for value in declared],actual_root_bytes=list(map(len,before)),
        before=[raw.hex() for raw in before],before_sha256=[build.sha(raw) for raw in before],
        expected_return_u64=str(wanted[0]),expected_after_sha256=[build.sha(raw) for raw in wanted[1]],
        deadline_seconds=DEADLINE,machine_entry_proved=False,context=extra))
    arm()
    try:status=int(function(*arguments))
    except BaseException as error:
        journal.append(dict(kind='call_exception',call_key=call_key,error=repr(error),
                            machine_entry_proved=False,normal_return_known=False))
        raise
    finally:signal.alarm(0)
    # No canary or payload observation may run before this durable marker.
    journal.append(dict(kind='returned_u64',call_key=call_key,return_u64=str(status)))
    arm()
    try:
        observations=[]
        for index in range(3):
            try:
                row=(dict(readable=True,payload_hex='',left_canary_hex='',right_canary_hex='',
                          canaries_intact=True,null_payload_pointer=True) if buffers is None else buffers[index].observe())
            except BaseException as error:
                row=dict(readable=False,payload_hex=None,canaries_intact=False,error=repr(error))
            journal.append(dict(kind='root_observed',call_key=call_key,root=index,observation=row))
            observations.append(row)
        row=record(case_id,role,before,observations,declared,status,wanted,call_key=call_key,**extra)
        journal.append(dict(kind='observation_complete' if row['observation_complete'] else 'observation_failed',
            call_key=call_key,all_roots_readable=row['all_roots_readable'],canaries_intact=row['canaries_intact'],
            matches_reference=row['matches_reference'],complete_refusal_preserved=row['complete_refusal_preserved'],
            after_sha256=row['after_sha256']))
        return row
    finally:signal.alarm(0)

class Trace:
    def __init__(self,path,journal):
        self.path=Path(path);self.section=self.path.name.removesuffix('.jsonl.gz');self.journal=journal
        self.raw=self.path.open('xb')
        self.stream=gzip.GzipFile(filename='',mode='wb',fileobj=self.raw,mtime=0)
        self.rows=0;self.calls=0;self.complete=0;self.failed=0;self.statuses={};self.exports={}
    def append(self,row):
        self.stream.write((json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode())
        self.rows+=1
        if row['kind']=='native_call':
            self.calls+=1
            self.complete+=int(row['observation_complete']);self.failed+=int(not row['observation_complete'])
            self.statuses[row['return_u64']]=self.statuses.get(row['return_u64'],0)+1
            self.exports[row['export']]=self.exports.get(row['export'],0)+1
    def close(self):
        self.stream.close();self.raw.close()
        return dict(artifact=build.identity(self.path),rows=self.rows,recorded_returns=self.calls,
            completed_observations=self.complete,failed_observations=self.failed,
            return_counts=self.statuses,export_returns=self.exports)

def invoke(trace,function,role,case_id,buffers,declared=None,*,strict=True,**extra):
    before=tuple(buffer.checked() for buffer in buffers)
    declared=tuple(map(len,before)) if declared is None else tuple(declared)
    arguments=[]
    for buffer,length in zip(buffers,declared,strict=True):arguments.extend((buffer.pointer,length))
    key=f'{trace.section}/{role}/{case_id}'
    row=execute_observed(trace.journal,function,role,case_id,key,before,declared,arguments,buffers,**extra)
    trace.append(row)
    assert row['observation_complete'],(case_id,role,'incomplete or damaged observation')
    if strict:assert row['matches_reference'],(case_id,role,row['return_u64'],row['expected_return_u64'])
    return row

def ordinary(library_functions,traces):
    literal=reference.cases()
    for role,function in library_functions.items():
        for name,before in literal:
            invoke(traces['literal'],function,role,name,[Buffer(raw) for raw in before])
        for root,size in enumerate(SIZES):
            for value in ((1<<32)+size,(1<<63)+size,MAX):
                lengths=list(SIZES);lengths[root]=value
                invoke(traces['declared_lengths'],function,role,f'wide-length-{root}-{value}',
                       [Buffer(raw) for raw in reference.fixture()],lengths)
    assert traces['literal'].calls==2*len(literal)
    assert traces['declared_lengths'].calls==18

def driver_edit(trace,case_id,buffers,changes):
    before=tuple(buffer.checked() for buffer in buffers)
    wanted=bytearray(before[0])
    for offset,raw in changes:
        buffers[0].replace(offset,raw);wanted[offset:offset+len(raw)]=raw
    after=tuple(buffer.checked() for buffer in buffers)
    assert after==(bytes(wanted),before[1],before[2])
    row=dict(kind='test_driver_edit',id=case_id,buffer_id=case_id.split('/')[0],
        before=[raw.hex() for raw in before],after=[raw.hex() for raw in after],
        before_sha256=[build.sha(raw) for raw in before],after_sha256=[build.sha(raw) for raw in after],
        changes=[dict(offset=offset,bytes=raw.hex()) for offset,raw in changes],
        native_calls=0,policy_bootstrap_invoked=False,loader_invoked=False)
    trace.journal.append(row)
    trace.append(row)

def retained(library_functions,trace):
    def roots():return [Buffer(raw) for raw in reference.fixture()]
    def call(group,step,role,buffers):
        return invoke(trace,library_functions[role],role,f'{group}/{step}',buffers,
                      buffer_id=group,retained_same_buffer_allocation=True)
    direct=roots()
    assert call('provider-first',0,'provider',direct)['return_u64']=='0'
    call('provider-first',1,'adapter',direct)
    call('provider-first',2,'provider',direct)
    adapted=roots()
    assert call('adapter-first',0,'adapter',adapted)['return_u64']=='0'
    call('adapter-first',1,'provider',adapted)
    call('adapter-first',2,'adapter',adapted)
    policy_marker=bytes((index*13+0x31)&255 for index in range(128))
    ranges=reference.pack((0x40000000,0x40001000,0x40004000,0x40008000))
    ceiling=reference.pack((0x40048000,))
    driver_edit(trace,'adapter-first/publish-data-after-config',adapted,
                ((1168,ranges),(1200,ceiling),(1280,policy_marker)))
    call('adapter-first',3,'adapter',adapted)
    call('adapter-first',4,'provider',adapted)
    for name,offset,payload,roles in (
        ('premature-policy',1280,policy_marker,('adapter','provider')),
        ('premature-load-ranges',1168,ranges,('adapter',)),
        ('premature-byte-ceiling',1200,ceiling,('adapter',))):
        buffers=roots()
        driver_edit(trace,name+'/before-config',buffers,((offset,payload),))
        for step,role in enumerate(roles):call(name,step,role,buffers)
    assert trace.calls==12 and trace.rows==16

def negative_controls(modules,trace):
    witnesses={
        'wrong-magic':reference.fixture(),
        'wrong-shared-book':reference.fixture(),
        'ignore-original-failure':reference.fixture(phase=7),
        'truncate-private-status':reference.fixture(phase=7),
        'provider-ignore-tail':reference.fixture(dirty=8192),
    }
    assert set(witnesses)==set(build.EDITS)
    result=[]
    for name,before in witnesses.items():
        # All controls use complete allocated roots; even a wrong adapter store
        # stays within the test allocation. Invalid-length NULL probes use only
        # the correct graph in separate, deadline-bounded children.
        assert tuple(map(len,before))==SIZES
        library,funcs=functions(modules[name])
        row=invoke(trace,funcs['adapter'],'adapter',name,[Buffer(raw) for raw in before],
                   strict=False,variant=name,library=modules[name]['library'])
        assert row['matches_reference'] is False,name
        result.append(dict(variant=name,detected=True,return_u64=row['return_u64'],
            expected_return_u64=row['expected_return_u64'],native_calls=1,
            source_sha256={role:item['source_sha256'] for role,item in modules[name]['objects'].items()},
            library=modules[name]['library']))
    assert trace.calls==len(build.EDITS)
    return result

class Guard:
    def __init__(self,raw,edge,readonly):
        self.libc=C.CDLL(None,use_errno=True)
        self.libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
        self.libc.mmap.restype=C.c_void_p
        self.libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
        self.libc.mprotect.restype=C.c_int
        self.libc.munmap.argtypes=[C.c_void_p,C.c_size_t];self.libc.munmap.restype=C.c_int
        self.length=len(raw);page=os.sysconf('SC_PAGE_SIZE')
        assert page>0 and self.length>0 and edge in ('start','end')
        self.capacity=((self.length+page-1)//page)*page;self.total=self.capacity+2*page
        self.base=self.libc.mmap(None,self.total,0,2|32,-1,0)
        assert self.base not in (None,C.c_void_p(-1).value),C.get_errno()
        self.middle=self.base+page
        assert self.libc.mprotect(self.middle,self.capacity,3)==0,C.get_errno()
        C.memset(self.middle,0xa7,self.capacity)
        self.pointer=self.middle+(0 if edge=='start' else self.capacity-self.length)
        self.left=self.pointer-self.middle;self.right=self.capacity-self.left-self.length
        C.memmove(self.pointer,raw,self.length)
        if readonly:assert self.libc.mprotect(self.middle,self.capacity,1)==0,C.get_errno()
    def observe(self):
        raw=C.string_at(self.middle,self.capacity)
        left=raw[:self.left];right=raw[self.left+self.length:]
        return dict(readable=True,payload_hex=raw[self.left:self.left+self.length].hex(),
            left_canary_hex=left.hex(),right_canary_hex=right.hex(),
            canaries_intact=left==b'\xa7'*self.left and right==b'\xa7'*self.right)
    def checked(self):
        row=self.observe();assert row['canaries_intact']
        return bytes.fromhex(row['payload_hex'])
    def close(self):
        assert self.libc.munmap(self.base,self.total)==0,C.get_errno()

def protected_specs():
    specs=[]
    for root,size in enumerate(SIZES):
        for length in (0,size-1,size+1,(1<<32)+size,(1<<63)+size,MAX):
            declared=list(SIZES);declared[root]=length
            specs.append(dict(id=f'null-shape-{root}-{length}',null=True,
                              before=(b'',b'',b''),declared=tuple(declared)))
    cases=(
        ('valid',reference.fixture()),
        ('phase-refusal',reference.fixture(phase=7)),
        ('policy-refusal',reference.fixture(dirty=1280)),
        ('tail-refusal',reference.fixture(dirty=40959)),
        ('geometry-refusal',reference.fixture(request=(0,0x180000,0x400000,1))),
    )
    for name,before in cases:
        for edge in ('start','end'):
            specs.append(dict(id=f'guarded-{name}-{edge}',null=False,before=before,
                              declared=SIZES,edge=edge))
    assert len(specs)==28 and len({row['id'] for row in specs})==28
    return specs

def protected(module,trace,output,trace_descriptors):
    output=Path(output);output.mkdir();artifacts=[]
    for role in EXPORTS:
        for spec in protected_specs():
            key=f"protected/{role}/{spec['id']}"
            path=output/(role+'-'+spec['id']+'.json.gz')
            child_journal=Journal(trace.journal.path.parent/(role+'-'+spec['id']+'.jsonl'),
                dict(section='protected',role=role,id=spec['id'],library=module['library']))
            parent_pid=os.getpid();parent_group=os.getpgrp()
            pid=os.fork()
            if pid==0:
                guards=[]
                try:
                    guard=arm_parent_death(parent_pid,parent_group)
                    child_journal.append(dict(kind='process_armed',guard=guard))
                    # Never use or finalize inherited parent gzip writers.
                    for descriptor in trace_descriptors:os.close(descriptor)
                    arm()
                    library,funcs=functions(module)
                    before=spec['before'];declared=spec['declared']
                    wanted=expected(role,before,declared)
                    if spec['null']:
                        arguments=[value for length in declared for value in (None,length)]
                        buffers=None
                    else:
                        guards=[Guard(raw,spec['edge'],index!=0 or wanted[0]!=0)
                                for index,raw in enumerate(before)]
                        buffers=guards
                        arguments=[value for guard,length in zip(guards,declared,strict=True)
                                   for value in (guard.pointer,length)]
                    row=execute_observed(child_journal,funcs[role],role,spec['id'],key,before,declared,
                        arguments,buffers,variant='correct',library=module['library'],
                        null_payload_pointers=spec['null'],
                        guard_edge=None if spec['null'] else spec['edge'],
                        read_only_roots=[] if spec['null'] else ([0,1,2] if wanted[0] else [1,2]),
                        both_guard_pages_PROT_NONE=not spec['null'])
                    path.write_bytes(gzip.compress((json.dumps(row,sort_keys=True)+'\n').encode(),mtime=0))
                    for guard in guards:guard.close()
                    os._exit(0 if row['observation_complete'] and row['matches_reference'] else 1)
                except BaseException as error:
                    try:child_journal.append(dict(kind='child_exception',call_key=key,error=repr(error)))
                    except BaseException:pass
                    os._exit(1)
            while True:
                try:waited,status=os.waitpid(pid,0);break
                except InterruptedError:continue
            assert waited==pid
            success=os.WIFEXITED(status) and os.WEXITSTATUS(status)==0
            outcome=dict(kind='child_outcome',call_key=key,id=spec['id'],role=role,wait_status=status,
                child_pid=pid,exited=os.WIFEXITED(status),exit_code=os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
                signal=os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,deadline_seconds=DEADLINE,
                successful_exit=success,journal=build.identity(child_journal.path),
                unresolved_until_journal_reconciliation=not success)
            trace.journal.append(outcome)
            if path.is_file():
                row=json.loads(gzip.decompress(path.read_bytes()))
                assert row['kind']=='native_call' and row['call_key']==key
                row['child_outcome']=outcome;row['child_artifact']=build.identity(path)
                trace.append(row);artifacts.append(row['child_artifact'])
            else:
                row=None;trace.append(outcome)
            assert success and row is not None,outcome
            assert row['observation_complete'] and row['matches_reference'],(key,row['return_u64'])
    assert trace.calls==2*len(protected_specs())
    return artifacts

def reconcile_journals(directory):
    """Read saved data only; never load a subject library or call an export."""
    directory=Path(directory);calls={};artifacts=[];problems=[];outcomes=[];retained={}
    for path in sorted(directory.glob('*.jsonl')):
        before_identity=build.identity(path);sequence=0;previous=None;issue=None
        try:
            with path.open('rb') as stream:
                while True:
                    raw=stream.readline(1<<20)
                    if not raw:break
                    if not raw.endswith(b'\n'):
                        issue=dict(kind='incomplete_or_oversize_line',line=sequence,bytes=len(raw));break
                    event=json.loads(raw)
                    assert event['sequence']==sequence and event['previous_sha256']==previous
                    kind=event['kind']
                    if sequence==0:
                        assert kind=='journal_header' and event['schema']==JOURNAL_SCHEMA
                    elif kind=='attempted':
                        key=event['call_key'];assert key not in calls
                        roots=tuple(bytes.fromhex(value) for value in event['before'])
                        declared=tuple(int(value) for value in event['declared_lengths'])
                        assert len(roots)==len(declared)==3
                        assert list(map(len,roots))==event['actual_root_bytes']
                        hashes=[build.sha(value) for value in roots]
                        assert hashes==event['before_sha256'] and event['machine_entry_proved'] is False
                        wanted=expected(event['role'],roots,declared)
                        expected_hashes=[build.sha(value) for value in wanted[1]]
                        assert str(wanted[0])==event['expected_return_u64']
                        assert expected_hashes==event['expected_after_sha256']
                        buffer_id=event['context'].get('buffer_id')
                        if buffer_id is not None:
                            if buffer_id in retained:assert hashes==retained[buffer_id]
                            else:assert roots==reference.fixture()
                        calls[key]=dict(role=event['role'],section=key.split('/')[0],buffer_id=buffer_id,
                            sizes=list(map(len,roots)),before_sha256=hashes,
                            expected_return_u64=str(wanted[0]),expected_after_sha256=expected_hashes,
                            return_u64=None,roots={},terminal=None,call_exception=False)
                    elif kind=='returned_u64':
                        row=calls[event['call_key']];value=event['return_u64']
                        assert row['return_u64'] is None and isinstance(value,str)
                        assert str(int(value))==value and 0<=int(value)<=MAX
                        row['return_u64']=value
                    elif kind=='root_observed':
                        row=calls[event['call_key']];index=event['root'];observed=event['observation']
                        assert row['return_u64'] is not None and index in range(3) and index not in row['roots']
                        assert type(observed['readable']) is bool and type(observed['canaries_intact']) is bool
                        if observed['readable']:
                            payload=bytes.fromhex(observed['payload_hex'])
                            left=bytes.fromhex(observed['left_canary_hex']);right=bytes.fromhex(observed['right_canary_hex'])
                            assert len(payload)==row['sizes'][index]
                            intact=left==b'\xa7'*len(left) and right==b'\xa7'*len(right)
                            assert observed['canaries_intact']==intact
                            saved=dict(readable=True,sha256=build.sha(payload),intact=intact)
                        else:
                            assert observed['payload_hex'] is None and observed['canaries_intact'] is False
                            saved=dict(readable=False,sha256=None,intact=False)
                        row['roots'][index]=saved
                    elif kind in ('observation_complete','observation_failed'):
                        row=calls[event['call_key']]
                        assert row['return_u64'] is not None and row['terminal'] is None and set(row['roots'])=={0,1,2}
                        roots=[row['roots'][index] for index in range(3)]
                        readable=all(root['readable'] for root in roots)
                        intact=readable and all(root['intact'] for root in roots)
                        hashes=[root['sha256'] for root in roots]
                        matches=readable and row['return_u64']==row['expected_return_u64'] and hashes==row['expected_after_sha256']
                        preserved=readable and (row['return_u64']=='0' or hashes==row['before_sha256'])
                        assert (event['all_roots_readable'],event['canaries_intact'],event['matches_reference'],
                            event['complete_refusal_preserved'],event['after_sha256'])==(readable,intact,matches,preserved,hashes)
                        assert (kind=='observation_complete')==intact
                        row.update(terminal=kind,matches_reference=matches)
                        if readable and row['buffer_id'] is not None:retained[row['buffer_id']]=hashes
                    elif kind=='call_exception':
                        row=calls[event['call_key']]
                        assert row['return_u64'] is None and event['normal_return_known'] is False
                        row['call_exception']=True
                    elif kind=='test_driver_edit':
                        before=tuple(bytes.fromhex(value) for value in event['before'])
                        after=tuple(bytes.fromhex(value) for value in event['after'])
                        assert len(before)==len(after)==3
                        before_hashes=[build.sha(value) for value in before]
                        after_hashes=[build.sha(value) for value in after]
                        assert before_hashes==event['before_sha256'] and after_hashes==event['after_sha256']
                        buffer_id=event['buffer_id']
                        if buffer_id in retained:assert before_hashes==retained[buffer_id]
                        else:assert before==reference.fixture()
                        wanted=bytearray(before[0])
                        for change in event['changes']:
                            offset=change['offset'];payload=bytes.fromhex(change['bytes'])
                            assert 0<=offset<=offset+len(payload)<=len(wanted)
                            wanted[offset:offset+len(payload)]=payload
                        assert after==(bytes(wanted),before[1],before[2])
                        assert event['native_calls']==0 and event['policy_bootstrap_invoked'] is False
                        assert event['loader_invoked'] is False
                        retained[buffer_id]=after_hashes
                    elif kind=='child_outcome':outcomes.append(event)
                    else:
                        assert kind in ('child_exception','campaign_complete','campaign_exception','process_armed')
                    previous=build.sha(raw);sequence+=1
        except BaseException as error:
            issue=dict(kind='invalid_journal_record',line=sequence,error=repr(error))
        after_identity=build.identity(path)
        if before_identity!=after_identity:issue=dict(kind='journal_changed_while_reading')
        artifacts.append(dict(artifact=after_identity,valid_prefix_records=sequence,problem=issue))
        if issue is not None:problems.append(dict(path=str(path),**issue))
    unknown_attempts=sorted(key for key,row in calls.items() if row['return_u64'] is None)
    unknown_observations=sorted(key for key,row in calls.items() if row['return_u64'] is not None and row['terminal'] is None)
    failed_observations=sorted(key for key,row in calls.items() if row['terminal']=='observation_failed')
    mismatches=sorted(key for key,row in calls.items() if row['terminal']=='observation_complete' and
        row['matches_reference']!=(row['section']!='incorrect_controls'))
    section_counts={};export_counts={}
    for key,row in calls.items():
        section=section_counts.setdefault(row['section'],dict(attempted=0,known_returns=0,complete=0,failed=0))
        section['attempted']+=1
        if row['return_u64'] is not None:
            section['known_returns']+=1
            export_counts[EXPORTS[row['role']]]=export_counts.get(EXPORTS[row['role']],0)+1
        section['complete']+=int(row['terminal']=='observation_complete')
        section['failed']+=int(row['terminal']=='observation_failed')
    identities={row['artifact']['path']:row['artifact'] for row in artifacts}
    for outcome in outcomes:
        if identities.get(outcome['journal']['path'])!=outcome['journal']:
            problems.append(dict(kind='child_journal_identity_mismatch',call_key=outcome['call_key']))
    return dict(schema=JOURNAL_SCHEMA,artifacts=artifacts,problems=problems,
        attempted_before_call_markers=len(calls),
        known_returns=sum(row['return_u64'] is not None for row in calls.values()),
        completed_observations=sum(row['terminal']=='observation_complete' for row in calls.values()),
        failed_observations=len(failed_observations),failed_observation_keys=failed_observations,
        unknown_attempt_outcomes=len(unknown_attempts),unknown_attempt_keys=unknown_attempts,
        returned_without_terminal_observation=len(unknown_observations),
        unresolved_observation_keys=unknown_observations,
        semantic_relation_failures=mismatches,section_counts=section_counts,export_returns=export_counts,
        child_failures=[row for row in outcomes if not row['successful_exit']],
        accounting_complete=not problems and not unknown_attempts and not unknown_observations,
        additional_unparsed_outcomes_possible=bool(problems),
        attempt_scope='Durable intent before call; no proof of machine entry.',
        counter_scope='Known returns and observations are lower bounds when a journal is incomplete.')

def require_complete_accounting(ledger):
    assert ledger['accounting_complete'] and not ledger['failed_observations']
    assert not ledger['semantic_relation_failures'] and not ledger['child_failures']
    counts={'literal':2*len(reference.cases()),'declared_lengths':18,
            'retained':12,'protected':2*len(protected_specs()),'incorrect_controls':len(build.EDITS)}
    assert set(ledger['section_counts'])==set(counts)
    for section,count in counts.items():
        assert ledger['section_counts'][section]==dict(attempted=count,known_returns=count,complete=count,failed=0)
    assert ledger['attempted_before_call_markers']==ledger['known_returns']==ledger['completed_observations']==sum(counts.values())
    return counts

def campaign(compiled,evidence,output):
    result=dict(schema=SCHEMA,status='RUNNING',output=str(output),build_report=evidence,
        ordinary_configuration_exports_only=True,default_runtime_adopted=False,
        boot_coupling=False,loader_calls=0,policy_bootstrap_calls=0,
        privileged_provider_calls=0,physical_backend_calls=0,guest_executions=0,
        full_linux_acceptance='HOLD',sections={},native_call_deadline_seconds=DEADLINE,
        interpreter=build.identity(Path(sys.executable).resolve()))
    assert PROCESS_GUARD and PROCESS_GUARD['parent_death_signal']==signal.SIGKILL
    assert PROCESS_GUARD['pid']==os.getpid() and PROCESS_GUARD['process_group']==os.getpgrp()
    traces={};journal=Journal(output/'journals'/'ordinary.jsonl',dict(build_report=evidence,process_guard=PROCESS_GUARD))
    build.prior.write_json(output/'report.json',result)
    try:
        result['source_inputs']=compiled['source_inputs']
        result['compiler_bindings']=compiled['compilers']
        result['compiled_modules']={name:module['library'] for name,module in compiled['modules'].items()}
        for name in ('literal','declared_lengths','retained','protected','incorrect_controls'):
            traces[name]=Trace(output/(name+'.jsonl.gz'),journal)
        library,funcs=functions(compiled['modules']['correct'])
        ordinary(funcs,traces)
        retained(funcs,traces['retained'])
        result['protected_child_artifacts']=protected(compiled['modules']['correct'],
            traces['protected'],output/'protected-children',
            tuple(trace.raw.fileno() for trace in traces.values()))
        result['incorrect_controls']=negative_controls(compiled['modules'],traces['incorrect_controls'])
        assert build.identity(evidence['path'])==evidence
        journal.append(dict(kind='campaign_complete'))
        ledger=reconcile_journals(output/'journals');counts=require_complete_accounting(ledger)
        correct=sum(count for name,count in counts.items() if name!='incorrect_controls')
        incorrect=counts['incorrect_controls']
        result.update(status='OBSERVED',correct_native_calls=correct,incorrect_native_calls=incorrect,
            native_target_calls=correct+incorrect,static_bindings_verified_before=True,
            static_bindings_verified_after=False,
            retained_sequences=5,retained_driver_edits=4,configuration_before_policy_checked=True,
            policy_fixture_scope='Test-driver allocation marker at 1280; no policy bootstrap invocation.',
            load_data_fixture_scope='Test-driver writes at 1168 and 1200; no loader invocation.',
            actual_pointer_identity_authentication=False,
            graph=dict(objects=2,abi_records=3,external_call_relocations=1),
            stack_scope='Both ordinary exports; boot and syscall stacks remain unqualified.')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        try:journal.append(dict(kind='campaign_exception',error=repr(error)))
        except BaseException as journal_error:result['journal_write_error']=repr(journal_error)
    finally:
        for name,trace in traces.items():
            try:result['sections'][name]=trace.close()
            except BaseException as error:
                result.update(status='FAIL');result.setdefault('trace_close_errors',{})[name]=repr(error)
        result['journal_accounting']=reconcile_journals(output/'journals')
        result['recorded_return_rows']=sum(row['recorded_returns'] for row in result['sections'].values())
        if result['status']=='OBSERVED':
            require_complete_accounting(result['journal_accounting'])
            assert result['recorded_return_rows']==result['native_target_calls']
        else:
            for key in ('native_target_calls','correct_native_calls','incorrect_native_calls'):result.pop(key,None)
        build.prior.write_json(output/'report.json',result)
    return result

def arm_parent_death(parent_pid,parent_group):
    """Linux fork children must arm their own death signal before any subject work."""
    libc=C.CDLL(None,use_errno=True)
    libc.prctl.argtypes=[C.c_int,C.c_ulong,C.c_ulong,C.c_ulong,C.c_ulong]
    libc.prctl.restype=C.c_int
    if libc.prctl(1,int(signal.SIGKILL),0,0,0)!=0:
        raise OSError(C.get_errno(),'PR_SET_PDEATHSIG')
    # A parent that died before prctl is not covered by the newly armed signal.
    if os.getppid()!=parent_pid:os._exit(125)
    observed=C.c_int(0)
    if libc.prctl(2,C.addressof(observed),0,0,0)!=0:
        raise OSError(C.get_errno(),'PR_GET_PDEATHSIG')
    assert observed.value==signal.SIGKILL and os.getpgrp()==parent_group
    return dict(pid=os.getpid(),parent_pid=parent_pid,process_group=parent_group,
        parent_death_signal=int(observed.value),parent_pid_race_checked=True,
        inherited_outer_process_group=True)

class SupervisorInterrupted(BaseException):
    def __init__(self,signum):
        super().__init__(f'supervisor interrupted by signal {signum}')
        self.signum=signum

def supervise(action,seconds):
    """Remain in the outer stage group and reclaim every controlled subject fork."""
    global PROCESS_GUARD
    assert 0<seconds<=3600
    parent_pid=os.getpid();parent_group=os.getpgrp();pid=None;reaped=False
    signals={signal.SIGTERM,signal.SIGINT}
    previous_handlers={number:signal.getsignal(number) for number in signals}
    previous_child_handler=signal.getsignal(signal.SIGCHLD)
    previous_mask=signal.pthread_sigmask(signal.SIG_BLOCK,signals)
    active_mask=previous_mask-signals
    def interrupted(signum,frame):raise SupervisorInterrupted(signum)
    def stop_worker():
        # The child is still unreaped, so this PID cannot name another process.
        if pid is not None and pid>0 and not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
    try:
        signal.signal(signal.SIGCHLD,signal.SIG_DFL)
        for number in signals:signal.signal(number,interrupted)
        pid=os.fork()
        if pid==0:
            try:
                for number in signals:signal.signal(number,signal.SIG_DFL)
                PROCESS_GUARD=arm_parent_death(parent_pid,parent_group)
                signal.pthread_sigmask(signal.SIG_SETMASK,active_mask)
                code=int(action())
            except BaseException as error:
                try:sys.stderr.write(repr(error)+'\n')
                finally:os._exit(1)
            os._exit(code)
        signal.pthread_sigmask(signal.SIG_SETMASK,active_mask)
        deadline=time.monotonic()+seconds;timed_out=False
        while True:
            event=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if event is not None:break
            if time.monotonic()>=deadline:
                timed_out=True;stop_worker();break
            time.sleep(0.02)
        signal.pthread_sigmask(signal.SIG_BLOCK,signals)
        while True:
            try:waited,status=os.waitpid(pid,0);break
            except InterruptedError:continue
        reaped=True;assert waited==pid
        signal.pthread_sigmask(signal.SIG_SETMASK,active_mask)
        return dict(wait_status=status,worker_pid=pid,parent_pid=parent_pid,process_group=parent_group,exited=os.WIFEXITED(status),
            exit_code=os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
            signal=os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
            timed_out=timed_out,deadline_seconds=seconds,inherited_outer_process_group=True,
            parent_death_signal=int(signal.SIGKILL))
    except BaseException:
        signal.pthread_sigmask(signal.SIG_BLOCK,signals)
        stop_worker()
        if pid is not None and pid>0 and not reaped:
            while True:
                try:os.waitpid(pid,0);break
                except InterruptedError:continue
            reaped=True
        raise
    finally:
        signal.signal(signal.SIGCHLD,previous_child_handler)
        for number,handler in previous_handlers.items():signal.signal(number,handler)
        signal.pthread_sigmask(signal.SIG_SETMASK,previous_mask)

def run(build_report,output,*,campaign_timeout=CAMPAIGN_DEADLINE):
    assert sys.platform.startswith('linux') and C.sizeof(C.c_void_p)==8 and C.sizeof(C.c_uint64)==8
    build_report=Path(build_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    evidence=build.identity(build_report);compiled=json.loads(build_report.read_bytes())
    initial=dict(schema=SCHEMA,status='RUNNING',output=str(output),build_report=evidence,
        native_counts_pending_journal_reconciliation=True,subject_exports_loaded_by_supervisor=False)
    build.prior.write_json(output/'report.json',initial)
    try:
        # Decoder/profile verification stays outside the subject worker. It
        # therefore creates no unguarded subprocess descendants in that worker.
        build.verify(compiled)
        initial['static_bindings_verified_before']=True
        build.prior.write_json(output/'report.json',initial)
        outcome=supervise(lambda:0 if campaign(compiled,evidence,output)['status']=='OBSERVED' else 1,campaign_timeout)
    except BaseException as error:
        outcome=dict(supervisor_error=repr(error),exited=False,exit_code=None)
    try:result=json.loads((output/'report.json').read_bytes())
    except BaseException as error:result=dict(initial,report_read_error=repr(error))
    result['worker_outcome']=outcome
    ledger=reconcile_journals(output/'journals');result['journal_accounting']=ledger
    good=outcome.get('exited') and outcome.get('exit_code')==0 and result.get('status')=='OBSERVED'
    if good:
        try:
            require_complete_accounting(ledger)
            assert ledger['known_returns']==result['native_target_calls']==result['recorded_return_rows']
            build.verify(compiled)
            assert build.identity(build_report)==evidence
            result.update(status='PASS',static_bindings_verified_before_and_after=True,
                          static_bindings_verified_after=True)
        except BaseException as error:
            good=False;result['final_reconciliation_error']=repr(error)
    if not good:
        result['status']='FAIL'
        for key in ('native_target_calls','correct_native_calls','incorrect_native_calls'):result.pop(key,None)
        result['failure_count_scope']='Use durable attempts, known returns and unknown outcomes; no total native-call count is asserted.'
    result['native_counts_pending_journal_reconciliation']=False
    result['subject_exports_loaded_by_supervisor']=False
    result['gzip_trace_artifacts']=[build.identity(path) for path in sorted(output.glob('*.jsonl.gz'))]
    result['failure_accounting_requires_complete_gzip']=False
    build.prior.write_json(output/'report.json',result)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--campaign-timeout',type=int,default=CAMPAIGN_DEADLINE)
    args=parser.parse_args();result=run(args.build_report,args.output,campaign_timeout=args.campaign_timeout)
    ledger=result['journal_accounting']
    print(json.dumps(dict(status=result['status'],attempted_before_call_markers=ledger['attempted_before_call_markers'],
        known_returns=ledger['known_returns'],completed_observations=ledger['completed_observations'],
        unknown_attempt_outcomes=ledger['unknown_attempt_outcomes'],
        returned_without_terminal_observation=ledger['returned_without_terminal_observation'])))
    if result['status']!='PASS':raise SystemExit(1)

if __name__=='__main__':main()
