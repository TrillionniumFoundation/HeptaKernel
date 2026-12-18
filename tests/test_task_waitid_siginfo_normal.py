#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded ordinary formatter histories and optional saved normal Linux comparison."""
from __future__ import annotations
import argparse, ctypes as C, gzip, hashlib, json, struct, subprocess, sys, time, traceback
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normal siginfo host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_waitid_siginfo_normal_build_support as native
sha,identity=native.sha,native.identity
MASK=(1<<64)-1
READY=int.from_bytes(b'HIAWID01','little')
GUARD=64
TAIL=32
SIZES=(32,128,128)
OFFSETS=(0,4,8,16,20,24)
WRITTEN=frozenset(i for at in OFFSETS for i in range(at,at+4))
PRESERVED=tuple(i for i in range(128) if i not in WRITTEN)
SCHEMA='heptakernel.task-waitid-siginfo-normal-host.v1'
SEED=hashlib.sha256(b'HeptaKernel ordinary waitid siginfo normal guarded histories v1').digest()
COMPARISON_SCHEMA='heptakernel.task-waitid-normal-linux-reference-host.v1'
COMPARISON_HELPER_SHA='da79b4125cf8fbe906f67481cd2d0e9b683a14d414ec0f10a4375afe94bad903'
REFERENCE_HELPER_SHA='fc11e146eaec0b6f5bdb5a653ab22de426c172f96040a45c4313c730a8eddf28'
EXPECTED_BASELINE_ENTRIES=1376
EXPECTED_SOURCE_CONTROLS=24
EXPECTED_ROOT_REUSES=480
EXPECTED_SAVED_LINUX_ENTRIES=256
CONTROL_ROWS=(
 ('context-shape-31',b'  start_context_wanted:usize = const() {"value":32}',b'  start_context_wanted:usize = const() {"value":31}','normal-1000-29-255-1-11-11'),
 ('result-shape-127',b'  start_result_wanted:usize = const() {"value":128}',b'  start_result_wanted:usize = const() {"value":127}','normal-1000-29-255-1-11-11'),
 ('siginfo-shape-127',b'  start_siginfo_wanted:usize = const() {"value":128}',b'  start_siginfo_wanted:usize = const() {"value":127}','normal-1000-29-255-1-11-11'),
 ('ignore-prior-status',b'  prior_success:bool = compare.eq(prior_component_status,prior_zero)',b'  prior_success:bool = compare.eq(prior_zero,prior_zero)','prior-status-1-0'),
 ('context-version-two',b'  context_one:u64 = const() {"value":1}',b'  context_one:u64 = const() {"value":2}','normal-1000-29-255-1-11-11'),
 ('uid-accepts-high-word',b'  context_uid_max:u64 = const() {"value":4294967295}',b'  context_uid_max:u64 = const() {"value":8589934591}','context-uid-4294967296'),
 ('ignore-context-reserved',b'  context_reserved_ok:bool = compare.eq(context_reserved,context_zero)',b'  context_reserved_ok:bool = compare.eq(context_zero,context_zero)','context-reserved-1'),
 ('ignore-ready',b'  check_magic_ok:bool = compare.eq(check_magic,check_ready)',b'  check_magic_ok:bool = compare.eq(check_ready,check_ready)','public-0-0'),
 ('ignore-present',b'  check_present_ok:bool = compare.eq(check_present,check_present_wanted)',b'  check_present_ok:bool = compare.eq(check_present_wanted,check_present_wanted)','public-32-0'),
 ('block-publishes',b'block unavailable()\n  unavailable_status:u64 = const() {"value":18446744073709551605}\n  ret(unavailable_status)\nend\nfn wsi_event_valid',b'block unavailable()\n  unavailable_status:u64 = const() {"value":0}\n  ret(unavailable_status)\nend\nfn wsi_event_valid','non-event-0-1-11-1000'),
 ('pid-accepts-high-bit',b'  event_pid_max:u64 = const() {"value":2147483647}',b'  event_pid_max:u64 = const() {"value":4294967295}','public-64-2147483648'),
 ('exit-accepts-256',b'  event_exit_max:u64 = const() {"value":255}',b'  event_exit_max:u64 = const() {"value":511}','normal-invalid-exit-256'),
 ('consumed-equal-epoch',b'  event_consumption_age:bool = compare.lt(event_event_epoch,event_registry_epoch)',b'  event_consumption_age:bool = compare.le(event_event_epoch,event_registry_epoch)','consumed-same-event-epoch'),
 ('observe-needs-headroom',b'  event_age_ok:bool = bool.or(event_is_observation,event_consumption_age)',b'  event_age_ok:bool = bool.and(event_is_observation,event_consumption_age)','normal-1000-29-255-1-18446744073709551615-18446744073709551615'),
 ('wrong-signo',b'  publish_sigchld:u64 = const() {"value":17}',b'  publish_sigchld:u64 = const() {"value":16}','normal-1000-29-255-1-11-11'),
 ('errno-is-signo',b'  publish_errno_written:u32 = call(start_siginfo,publish_output_errno_at,publish_zero)',b'  publish_errno_written:u32 = call(start_siginfo,publish_output_errno_at,publish_sigchld)','normal-1000-29-255-1-11-11'),
 ('code-in-padding',b'  publish_output_code_at:u64 = const() {"value":8}',b'  publish_output_code_at:u64 = const() {"value":12}','normal-1000-29-255-1-11-11'),
 ('pid-in-padding',b'  publish_output_pid_at:u64 = const() {"value":16}',b'  publish_output_pid_at:u64 = const() {"value":12}','normal-1000-29-255-1-11-11'),
 ('uid-in-padding',b'  publish_output_uid_at:u64 = const() {"value":20}',b'  publish_output_uid_at:u64 = const() {"value":28}','normal-1000-29-255-1-11-11'),
 ('status-in-padding',b'  publish_output_status_at:u64 = const() {"value":24}',b'  publish_output_status_at:u64 = const() {"value":28}','normal-1000-29-255-1-11-11'),
 ('status-is-encoded',b'  publish_exit_at:u64 = const() {"value":72}',b'  publish_exit_at:u64 = const() {"value":80}','normal-1000-29-255-1-11-11'),
 ('echild-keeps-uid',b'  publish_uid:u64 = select(publish_is_event,publish_context_uid,publish_zero)',b'  publish_uid:u64 = select(publish_is_event,publish_context_uid,publish_context_uid)','non-event-2-1-11-1000'),
 ('writes-eight-bytes',b'  v2:u64 = const() {"value":4}',b'  v2:u64 = const() {"value":8}','normal-1000-29-255-1-11-11'),
 ('event-epoch-is-registry',b'  event_event_epoch_at:u64 = const() {"value":112}',b'  event_event_epoch_at:u64 = const() {"value":104}','normal-1000-29-255-0-12-11'),
)

def words(*values):return struct.pack('<'+'Q'*len(values),*(x&MASK for x in values))
def word(raw,offset):return struct.unpack_from('<Q',raw,offset)[0]
def changed(raw,offset,value):
    result=bytearray(raw);struct.pack_into('<Q',result,offset,value&MASK);return bytes(result)
def pattern(seed,name,size):return hashlib.shake_256(seed+name.encode()).digest(size)
def context(*,status=0,uid=1000,version=1,reserved=0):return words(version,status,uid,reserved)

def public_result(*,disposition=3,observe=1,pid=29,exit_byte=255,after=11,event=11):
    normal=disposition==3
    return words(READY,1,128,disposition,int(disposition!=0),-10 if disposition==2 else 0,
        int(normal),int(normal),pid if normal else 0,exit_byte if normal else 0,
        exit_byte<<8 if normal else 0,int(normal and not observe),observe,after,event if normal else 0,0)

def prediction(before,lengths):
    """Independent public-record model; no object, native output or ABI result is read."""
    assert len(before)==len(lengths)==3
    assert all(isinstance(n,int) and 0<=n<=len(raw) and len(raw)>=size
        for raw,n,size in zip(before,lengths,SIZES,strict=True))
    info=dict(refusal_stage=None,disposition=None,result_inspected=False,
        write_offsets=[],written_bytes=0,preserved_siginfo_bytes=128,
        prior_component_status_is_separate_from_planned_linux_result=True)
    def refuse(code,stage):return code&MASK,tuple(before),dict(info,refusal_stage=stage)
    if tuple(lengths)!=SIZES:return refuse(-22,'shape')
    ctx,result,destination=(raw[:size] for raw,size in zip(before,SIZES,strict=True))
    version,status,uid,reserved=struct.unpack('<4Q',ctx)
    if status!=0:return refuse(-11,'previous-component-status')
    if version!=1 or reserved!=0 or uid>0xffffffff:return refuse(-22,'context')
    info['result_inspected']=True
    magic,version,nbytes,d,present,ret,event,code,pid,exit_byte,encoded,consumed,observed,after,epoch,reserved=struct.unpack('<16Q',result)
    if (magic,version,nbytes,reserved)!=(READY,1,128,0):return refuse(-22,'public-header')
    if d>3 or observed>1 or consumed>1 or after==0:return refuse(-22,'public-domain')
    info['disposition']=d
    if present!=int(d!=0) or ret!=((-10)&MASK if d==2 else 0):return refuse(-22,'public-result')
    if d==3:
        if event!=1 or code!=1 or not 1<=pid<=0x7fffffff or exit_byte>255:
            return refuse(-22,'normal-event')
        if encoded!=exit_byte<<8 or consumed!=1-observed:return refuse(-22,'normal-flags')
        if not 1<=epoch<=after or (consumed and epoch>=after):return refuse(-22,'normal-epoch')
    elif (event,code,pid,exit_byte,encoded,consumed,epoch)!=(0,0,0,0,0,0,0):
        return refuse(-22,'non-event-fields')
    if d==0:return refuse(-11,'block-pending')
    fields=(17,0,1,pid,uid,exit_byte) if d==3 else (0,0,0,0,0,0)
    out=bytearray(before[2])
    for at,value in zip(OFFSETS,fields,strict=True):struct.pack_into('<I',out,at,value)
    info.update(write_offsets=list(OFFSETS),written_bytes=24,preserved_siginfo_bytes=104,
        siginfo_fields=list(fields),planned_linux_result_u64=ret,observation_only=bool(observed))
    assert all(out[i]==before[2][i] for i in PRESERVED)
    return 0,(before[0],before[1],bytes(out)),info

def make_case(seed,label,ctx,result,*,lengths=SIZES,destination=None,kind='model',root_ids=None,reset_slots=()):
    values=(ctx,result,destination if destination is not None else pattern(seed,label+'/siginfo',128))
    before=tuple(raw+pattern(seed,label+'/tail/'+str(i),TAIL) for i,raw in enumerate(values))
    assert tuple(map(len,values))==SIZES
    expected,after,model=prediction(before,lengths)
    return dict(label=label,kind=kind,before=before,lengths=tuple(lengths),expected_result=expected,
        expected_after=after,model=model,root_ids=tuple(root_ids or (label+'/'+str(i) for i in range(3))),
        reset_slots=tuple(reset_slots))

def campaign(seed):
    rows=[]
    def add(label,ctx,result,**kw):rows.append(make_case(seed,label,ctx,result,**kw))
    uids=(0,1,1000,0x7fffffff,0xffffffff)
    for uid in uids:
      for pid in (1,29,65535,0x7fffffff):
       for code in (0,1,2,63,127,128,254,255):
        for obs,pairs in ((0,((12,11),(MASK,1),(MASK,MASK-1))),(1,((11,11),(MASK,MASK),(MASK,1)))):
         for after,event in pairs:
          add(f'normal-{uid}-{pid}-{code}-{obs}-{after}-{event}',context(uid=uid),
              public_result(observe=obs,pid=pid,exit_byte=code,after=after,event=event))
    for d in (0,1,2):
     for obs in (0,1):
      for after in (1,11,MASK):
       for uid in uids:
        add(f'non-event-{d}-{obs}-{after}-{uid}',context(uid=uid),public_result(disposition=d,observe=obs,after=after))
    valid=public_result()
    for slot,size in enumerate(SIZES):
     for length in (0,1,size-1,size+1,size+TAIL):
      lengths=list(SIZES);lengths[slot]=length
      add(f'shape-{slot}-{length}',context(),valid,lengths=lengths)
    for status in (1,11,1<<32,MASK-10,MASK):
     for variant in range(4):
      bad=valid if variant==0 else (bytes(128) if variant==1 else pattern(seed,f'stale/{variant}',128))
      ctx=context(status=status) if variant<2 else context(status=status,version=0,uid=MASK,reserved=1)
      add(f'prior-status-{status}-{variant}',ctx,bad)
    for name,values in (('version',(0,2,1<<32,(1<<32)+1,MASK)),('reserved',(1,1<<32,MASK)),
            ('uid',(1<<32,(1<<32)+1,MASK))):
     for value in values:add(f'context-{name}-{value}',context(**{name:value}),valid)
    mutations={0:(0,READY^1,MASK),8:(0,2,(1<<32)+1),16:(0,127,129,(1<<32)+128),
        24:(0,1,2,4,(1<<32)+3,MASK),32:(0,2,(1<<32)+1),40:(1,MASK,(-10)&MASK),
        48:(0,2,(1<<32)+1),56:(0,2,(1<<32)+1),64:(0,1<<31,(1<<32)+29,MASK),
        72:(256,(1<<32)+255,MASK),80:(0,255,0xff01,1<<40),88:(1,2,1<<32),
        96:(0,2,(1<<32)+1),104:(0,10),112:(0,12,MASK),120:(1,1<<32,MASK)}
    for at,values in mutations.items():
     for value in values:add(f'public-{at}-{value}',context(),changed(valid,at,value))
    for d in (0,1,2):
     base=public_result(disposition=d)
     for at in (48,56,64,72,80,88,112):
      for value in (1,1<<32):add(f'non-event-bad-{d}-{at}-{value}',context(),changed(base,at,value))
     add(f'non-event-present-{d}',context(),changed(base,32,int(d==0)))
     add(f'non-event-ret-{d}',context(),changed(base,40,0 if d==2 else (-10)&MASK))
    add('consumed-same-event-epoch',context(),public_result(observe=0,after=11,event=11))
    add('consumed-epoch-max-equal',context(),public_result(observe=0,after=MASK,event=MASK))
    add('normal-invalid-exit-256',context(),public_result(exit_byte=256))
    # The same three owned allocations and the destination's complete previous
    # contents survive each sequence. Only the two explicit read inputs refresh.
    for number,code in enumerate((0,1,2,63,127,128,254,255)):
     for uid in (0,0xffffffff):
      group=f'history-{number}-{uid}';keys=tuple(group+'/'+str(i) for i in range(3))
      stages=[('peek1',context(uid=uid),public_result(exit_byte=code)),
          ('peek2',context(uid=uid),public_result(exit_byte=code)),
          ('peek3',context(uid=uid),public_result(exit_byte=code)),
          ('consume',context(uid=uid),public_result(exit_byte=code,observe=0,after=12,event=11)),
          ('echild',context(uid=uid),public_result(disposition=2,after=12)),
          ('nohang',context(uid=uid),public_result(disposition=1,after=12)),
          ('block',context(uid=uid),public_result(disposition=0,after=12)),
          ('malformed',context(uid=uid),changed(valid,120,1)),
          ('old-ready-nonzero-status',context(uid=uid,status=MASK-10),valid),
          ('max-observe',context(uid=uid),public_result(exit_byte=code,after=MASK,event=MASK)),
          ('max-consume-invalid',context(uid=uid),public_result(exit_byte=code,observe=0,after=MASK,event=MASK))]
      previous=None
      for index,(name,ctx,result) in enumerate(stages):
       spec=make_case(seed,group+'/'+name,ctx,result,root_ids=keys,reset_slots=(0,1) if index else ())
       if previous is not None:
        spec['before']=(spec['before'][0],spec['before'][1],previous[2])
        spec['expected_result'],spec['expected_after'],spec['model']=prediction(spec['before'],spec['lengths'])
       previous=spec['expected_after'];rows.append(spec)
    assert len({r['label'] for r in rows})==len(rows)
    assert len(rows)==EXPECTED_BASELINE_ENTRIES
    return rows

def write_json(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def source_paths():return native.source_paths()
def save_inputs(output):
    rows={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
    for name,row in rows.items():
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
    verify_inputs(output,rows);return rows
def verify_inputs(output,rows):
    assert set(rows)=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in rows.items():
        assert identity(ROOT/name)==row
        raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
def artifact_manifest(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p!=output/'report.json'}
def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
        usercopy_qualified=False,fault_behavior_qualified=False,uid_authority_qualified=False,
        siginfo_user_pointer_qualified=False,task_authority_qualified=False,
        original_step_entries_added=0,actual_wait_syscalls_added=0,actual_task_creations_added=0,
        actual_task_terminations_added=0,privileged_operations_executed=0,guest_executions=0,
        pinned_kernel_executed=False,full_linux_acceptance='HOLD')
def inventory(rows):
    seen=set();destination_reuses=0;input_refreshes=0
    for row in rows:
        if row['root_ids'][2] in seen:
            assert 2 not in row['reset_slots'];destination_reuses+=1
        input_refreshes+=len(row['reset_slots']);seen.update(row['root_ids'])
    return dict(entries=[dict(index=i,label=r['label'],kind=r['kind'],lengths=list(r['lengths']),
        allocation_bytes=list(map(len,r['before'])),root_ids=list(r['root_ids']),reset_slots=list(r['reset_slots']),
        before_sha256=[sha(x) for x in r['before']],expected_result=r['expected_result'],
        expected_after_sha256=[sha(x) for x in r['expected_after']],model=r['model']) for i,r in enumerate(rows)],
        categories=dict(Counter(r['kind'] for r in rows)),entry_count=len(rows),
        unique_root_allocations=len({key for r in rows for key in r['root_ids']}),
        actual_address_reuse_obligations=3*len(rows)-len({key for r in rows for key in r['root_ids']}),
        destination_root_reuses_without_host_reset=destination_reuses,explicit_read_input_refreshes=input_refreshes,
        payload_bytes=sum(len(x) for r in rows for x in r['before']),guard_bytes=len(rows)*6*GUARD,
        full_siginfo_bytes_per_entry=128,success_write_bytes=24,success_preserved_bytes=104,
        refusal_preserved_bytes=128)

def decode_guarded(raw,size):
    raw=bytes.fromhex(raw) if isinstance(raw,str) else raw
    assert len(raw)==size+2*GUARD
    assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
    return raw[GUARD:-GUARD]

class Root:
    def __init__(self,payload):
        self.size=len(payload)
        self.owner=C.create_string_buffer(b'\x69'*GUARD+payload+b'\xb7'*GUARD,2*GUARD+len(payload))
        self.pointer=C.addressof(self.owner)+GUARD
    def replace(self,payload):
        assert len(payload)==self.size
        before=self.owner.raw;decode_guarded(before,self.size)
        C.memmove(self.pointer,payload,len(payload))
        after=self.owner.raw;assert decode_guarded(after,self.size)==payload
        return before,after

def load_library(path):
    path=Path(path).resolve();raw=path.read_bytes();parsed=native.elf(raw)
    section=parsed['sections']['.text'];library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
    address=C.cast(function,C.c_void_p).value
    base=address-parsed['symbols'][native.EXPORT]['value'];digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread();return library,function,reread,address

def checked_native(path):
    path=Path(path).resolve();row=identity(path);built=json.loads(path.read_bytes())
    native.verify(built);assert identity(path)==row
    return built,row

def saved_comparison(path,command_output=None,prior_receipt=None):
    """Recheck the original comparison in its own source root, never rebased here."""
    path=Path(path).resolve();report_id=identity(path);report=json.loads(path.read_bytes())
    assert report['schema']==COMPARISON_SCHEMA and report['status']=='PASS'
    assert report['native_entry_attempts']==report['native_entry_returns']==report['verified_entries']==288
    assert report['verified_entry_counts']==dict(publish=32,step=256)
    assert report['complete_readback']['actual_root_reuses_without_host_reset']==512
    additional=Path(report['additional_source_root']).resolve()
    helper=additional/'tests/test_task_waitid_normal_linux_reference.py'
    reference_helper=additional/'tests/linux_waitid_normal_reference.py'
    assert identity(helper)['sha256']==COMPARISON_HELPER_SHA
    assert identity(reference_helper)['sha256']==REFERENCE_HELPER_SHA
    assert report['source_inputs']['additional/tests/test_task_waitid_normal_linux_reference.py']['original']==identity(helper)
    assert report['source_inputs']['additional/tests/linux_waitid_normal_reference.py']['original']==identity(reference_helper)
    argv=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(helper),'--verify-only',str(path)]
    start=time.monotonic();status=dict(argv=argv,cwd=str(additional),timeout_seconds=600,status='STARTED')
    if command_output is not None:
        command_output=Path(command_output);command_output.mkdir(parents=True,exist_ok=False)
        write_json(command_output/'command.json',status)
    try:
        done=subprocess.run(argv,cwd=additional,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=600,check=False)
        status.update(status='RETURNED',returncode=done.returncode,elapsed_seconds=time.monotonic()-start)
        stdout,stderr=done.stdout,done.stderr
    except BaseException as error:
        stdout=getattr(error,'stdout',None) or b'';stderr=getattr(error,'stderr',None) or b''
        status.update(status='FAILED',error=repr(error),elapsed_seconds=time.monotonic()-start)
        if command_output is not None:
            (command_output/'stdout').write_bytes(stdout);(command_output/'stderr').write_bytes(stderr)
            write_json(command_output/'status.json',status)
        raise
    if command_output is not None:
        (command_output/'stdout').write_bytes(stdout);(command_output/'stderr').write_bytes(stderr)
        write_json(command_output/'status.json',status)
    assert done.returncode==0 and stderr==b''
    replay=json.loads(stdout);assert replay==report['complete_readback']
    assert identity(path)==report_id and identity(helper)['sha256']==COMPARISON_HELPER_SHA
    linux_id=report['linux_reference_report'];assert identity(linux_id['path'])==linux_id
    linux=json.loads(Path(linux_id['path']).read_bytes())
    assert linux['status']=='PASS' and linux['actual_waitid_returns']==256
    assert linux['complete_readback']==report['linux_reference_readback']
    assert identity(linux['observations']['path'])==linux['observations']
    observations=json.loads(Path(linux['observations']['path']).read_bytes())
    output=Path(report['output']);trace=output/'calls.jsonl.gz'
    assert identity(trace)==report['artifacts']['calls.jsonl.gz']
    receipt=dict(comparison_report=report_id,comparison_helper=identity(helper),reference_helper=identity(reference_helper),
        comparison_readback=replay,linux_reference_report=linux_id,linux_observations=linux['observations'],
        actual_linux_uname=observations['uname'],original_native_report=report['native_report'],
        original_trace=identity(trace),argv=argv,cwd=str(additional),timeout_seconds=600,
        stdout_sha256=sha(stdout),stderr_sha256=sha(stderr),returncode=done.returncode,
        no_original_component_or_linux_calls_added=True)
    if prior_receipt is not None:assert receipt==prior_receipt
    with gzip.open(trace,'rt') as stream:records=[json.loads(line) for line in stream]
    assert len(records)==288 and Counter(x['entry'] for x in records)==Counter(publish=32,step=256)
    return receipt,observations,records

def linux_comparison_cases(seed,observations,records):
    """Use actual saved step output and both original Linux siginfo buffers."""
    rows=[];seen=set()
    assert observations['actual_waitid_returns']==256 and len(observations['cases'])==32
    uid=observations['uid'];assert 0<=uid<=0xffffffff
    for record in records:
        if record['entry']!='step':continue
        case_index=record['case'];stage=record['stage'];key=(case_index,stage)
        assert key not in seen;seen.add(key)
        assert record['result']==0 and record['lengths']==[64,128,544]
        case=observations['cases'][case_index];call=case['calls'][stage]
        assert case['index']==case_index and call['stage']==stage
        actual_public=decode_guarded(record['after'][2],record['allocation_bytes'][2])[:128]
        linux_before=bytes.fromhex(call['before']);linux_after=bytes.fromhex(call['after'])
        assert len(linux_before)==len(linux_after)==256
        assert linux_before[:64]==linux_after[:64] and linux_before[192:]==linux_after[192:]
        sig_before,sig_after=linux_before[64:192],linux_after[64:192]
        spec=make_case(seed,f'linux-{case_index}-{stage}',context(uid=uid,status=record['result']),
            actual_public,destination=sig_before,kind='saved-linux')
        # This is a fresh, explicit comparison. The earlier reference did not
        # claim padding stability or zeroed ECHILD fields; refuse any mismatch.
        assert spec['expected_result']==0
        assert spec['expected_after'][2][:128]==sig_after,(case_index,stage,'Linux full siginfo footprint differs')
        assert all(sig_before[i]==sig_after[i] for i in PRESERVED)
        assert spec['model']['planned_linux_result_u64']==call['normal']['linux_return']&MASK
        spec['saved_linux']=dict(case=case_index,stage=stage,original_step_index=record['index'],
            previous_component_status=record['result'],public_sha256=sha(actual_public),
            linux_before_sha256=sha(sig_before),linux_after_sha256=sha(sig_after),
            raw_linux_record_offset=call['raw_offset'],decoded_siginfo=call['decoded_siginfo'],
            full_128_bytes_required=True,preserved_104_bytes_required=True)
        rows.append(spec)
    assert seen=={(case,stage) for case in range(32) for stage in range(8)} and len(rows)==256
    return rows

def controlled_source(name):
    selected=[row for row in CONTROL_ROWS if row[0]==name];assert len(selected)==1
    _,old,new,_=selected[0];source=native.SOURCE.read_bytes()
    assert old!=new and source.count(old)==1
    changed_source=source.replace(old,new,1);assert changed_source!=source
    return changed_source

def execution_cases(seed,linux_rows=()):
    rows=campaign(seed);by_name={r['label']:r for r in rows}
    for name,old,new,witness in CONTROL_ROWS:
        original=by_name[witness]
        assert original['reset_slots']==()
        spec=dict(original,label='control-'+name,kind='source-control',control=name,
            root_ids=tuple('control-'+name+'/'+str(i) for i in range(3)),reset_slots=())
        rows.append(spec)
    rows.extend(linux_rows)
    assert len({r['label'] for r in rows})==len(rows)
    assert len(CONTROL_ROWS)==EXPECTED_SOURCE_CONTROLS
    assert len(linux_rows) in (0,EXPECTED_SAVED_LINUX_ENTRIES)
    assert len(rows)==EXPECTED_BASELINE_ENTRIES+EXPECTED_SOURCE_CONTROLS+len(linux_rows)
    return rows

def rejection_reasons(result,after,spec):
    errors=[]
    if result!=spec['expected_result']:errors.append('return')
    for i,(got,wanted) in enumerate(zip(after,spec['expected_after'],strict=True)):
        if got!=wanted:errors.append('complete-buffer-'+str(i))
    return errors

def verify_control(report,built,native_id):
    assert report['schema']==SCHEMA+'.source-control' and report['status']=='COMPILED_CONTROL'
    assert report['original_native_report']==native_id and identity(native_id['path'])==native_id
    assert report['source_binding']==built['binding'] and report['compilers']==built['compilers']
    assert report['production_component_qualified'] is False and report['runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD' and report['component_entry_calls']==0
    assert report['compiled_object_count']==1 and report['compiler_invocations']==2
    source=controlled_source(report['name']);caller=report['caller'];obj=Path(caller['path'])
    raw,parsed,exports,records=native.inspect_object(caller)
    assert caller['source_sha256']==sha(source) and obj.with_suffix('.hepta').read_bytes()==source
    assert report['controlled_source']==identity(obj.with_suffix('.hepta'))
    assert caller['compiler_sha256']==built['compilers']['disjoint']['sha256']
    assert caller['empty_PATH_identical_compiles']==2
    for i in range(2):
        assert obj.with_name(f'{obj.stem}.compile-{i}.stdout').read_bytes()==raw
        assert obj.with_name(f'{obj.stem}.compile-{i}.stderr').read_bytes()==b''
    output=Path(report['output']);assert obj.parent==(output/'objects').resolve()
    assert set(report['compile_files'])=={p.name for p in obj.parent.iterdir() if p.is_file()}
    for row in report['compilers'].values():assert identity(row['path'])==row
    for row in report['compile_files'].values():assert identity(row['path'])==row
    graph=report['graph'];gate=graph['prelink']
    assert graph['object_paths']==[str(obj)] and graph['object_sha256']==[caller['object_sha256']]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1'
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(report['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=report['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    linked=graph['linked']
    assert linked['admitted_objects_match_linked_objects'] is linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[] and linked['native_observations']==[]
    assert report['shared_library']==identity(linked['path']) and report['shared_library']['sha256']==linked['shared_sha256']
    assert report['native_text_binding']==native.text_binding(caller,linked['path'])
    assert report['stack']==native.measure_stack(linked['path'])
    return report

def build_control(output,name,built,native_id):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA+'.source-control',status='FAIL',name=name,output=str(output),
        original_native_report=native_id,source_binding=built['binding'],compilers=built['compilers'],
        production_component_qualified=False,runtime_qualified=False,full_linux_acceptance='HOLD',
        component_entry_calls=0)
    try:
        objects=output/'objects';objects.mkdir();source=controlled_source(name)
        compiler=Path(built['compilers']['disjoint']['path'])
        assert identity(compiler)==built['compilers']['disjoint']
        caller=native.compile_source(objects,compiler,source,name='controlled-formatter')
        report['caller']=caller;native.inspect_object(caller)
        core=Path(built['compilers']['core']['path']);assert identity(core)==built['compilers']['core']
        gate_dir=output/'admission';gate_dir.mkdir()
        graph=native.unified.admit_and_link(core,gate_dir,[Path(caller['path'])],exported=native.EXPORT,
            expected_object_sha256=[caller['object_sha256']])
        report.update(status='COMPILED_CONTROL',compiled_object_count=1,compiler_invocations=2,
            graph=dict(object_paths=[caller['path']],object_sha256=[caller['object_sha256']],**graph),
            controlled_source=identity(Path(caller['path']).with_suffix('.hepta')),
            shared_library=identity(graph['linked']['path']),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={n:identity(gate_dir/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=native.text_binding(caller,graph['linked']['path']),
            stack=native.measure_stack(graph['linked']['path']))
        verify_control(report,built,native_id)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        try:write_json(output/'report.json',report)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Control report save also failed: '+repr(save_error))
        raise
    write_json(output/'report.json',report);return report

def oracle_controls(rows):
    """Pure saved-byte comparator checks; these are not native observations."""
    by_name={r['label']:r for r in rows};valid=by_name['normal-1000-29-255-1-11-11']
    refusals=[]
    for slot in range(3):
        at=0;after=list(valid['expected_after']);bad=bytearray(after[slot]);bad[at]^=1;after[slot]=bytes(bad)
        errors=rejection_reasons(0,after,valid);assert errors
        refusals.append(dict(name='readonly-or-output-'+str(slot),reasons=errors))
    for at in range(128):
        after=list(valid['expected_after']);bad=bytearray(after[2]);bad[at]^=1;after[2]=bytes(bad)
        errors=rejection_reasons(0,after,valid);assert errors
        refusals.append(dict(name='siginfo-byte-'+str(at),reasons=errors))
    for label in ('prior-status-1-0','non-event-0-1-11-1000','context-uid-4294967296'):
        spec=by_name[label];after=list(spec['expected_after']);bad=bytearray(after[2]);bad[0]^=1;after[2]=bytes(bad)
        errors=rejection_reasons(spec['expected_result'],after,spec);assert errors
        refusals.append(dict(name='refusal-write-'+label,reasons=errors))
    errors=rejection_reasons(1,valid['expected_after'],valid);assert errors
    refusals.append(dict(name='return-value',reasons=errors))
    guarded=b'\x69'*GUARD+valid['before'][2]+b'\xb7'*GUARD
    for at in (0,len(guarded)-1):
        bad=bytearray(guarded);bad[at]^=1
        try:decode_guarded(bad,len(valid['before'][2]))
        except AssertionError:refusals.append(dict(name='guard-'+str(at),reasons=['guard']))
        else:raise AssertionError('Corrupted guard accepted')
    return dict(status='PURE_COMPARATOR_CONTROLS_PASS',rejected=len(refusals),controls=refusals,
        component_entries=0,compiler_invocations=0,linux_wait_calls=0)

def prepare(output,normal_linux_comparison_report=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA+'.prepared',status='STARTED',output=str(output),**scope(),
        native_entry_attempts=0,native_entry_returns=0,compiler_invocations=0)
    try:
        sources=save_inputs(output);linux_rows=[];receipt=None
        if normal_linux_comparison_report is not None:
            receipt,observations,records=saved_comparison(normal_linux_comparison_report,output/'external-saved-verifier')
            linux_rows=linux_comparison_cases(SEED,observations,records)
        rows=execution_cases(SEED,linux_rows);planned=inventory(rows)
        for row in CONTROL_ROWS:controlled_source(row[0])
        (output/'seed.bin').write_bytes(SEED);write_json(output/'case-inventory.json',planned)
        write_json(output/'oracle-controls.json',oracle_controls(campaign(SEED)))
        verify_inputs(output,sources)
        report.update(status='PREPARED',source_inputs=sources,source_binding=native.source_binding(),
            planned_entries=len(rows),planned_categories=planned['categories'],
            planned_root_reuses=planned['actual_address_reuse_obligations'],
            planned_control_compiler_invocations=2*len(CONTROL_ROWS),external_saved_comparison=receipt,
            preparation_is_not_component_execution=True,artifacts=artifact_manifest(output))
        write_json(output/'report.json',report);return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        try:report['artifacts']=artifact_manifest(output);write_json(output/'report.json',report)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Preparation failure save also failed: '+repr(save_error))
        raise

def run(output,native_report,normal_linux_comparison_report=None):
    assert C.sizeof(C.c_void_p)==8 and sys.byteorder=='little'
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='STARTED',output=str(output),**scope(),
        native_entry_attempts=0,native_entry_returns=0,verified_entries=0,
        attempted_categories={},returned_categories={},verified_categories={},
        compiled_source_controls=0,rejected_source_controls=0,
        completed_control_compiler_invocations=0,source_control_reports={},
        normal_linux_saved_comparison_qualified=False)
    def save():write_json(output/'report.json',report)
    save()
    try:
        built,native_id=checked_native(native_report);sources=save_inputs(output)
        linux_rows=[];receipt=None
        if normal_linux_comparison_report is not None:
            receipt,observations,records=saved_comparison(normal_linux_comparison_report,output/'external-saved-verifier')
            linux_rows=linux_comparison_cases(SEED,observations,records)
        rows=execution_cases(SEED,linux_rows);planned=inventory(rows)
        (output/'seed.bin').write_bytes(SEED);write_json(output/'case-inventory.json',planned)
        write_json(output/'oracle-controls.json',oracle_controls(campaign(SEED)))
        report.update(native_report=native_id,source_inputs=sources,source_binding=built['binding'],
            original_graph=built['graph'],original_native_text_binding=built['native_text_binding'],
            original_native_stack=built['stack'],planned=planned,external_saved_comparison=receipt,
            tools=dict(python=identity(Path(sys.executable)),**built['compilers']))
        save()
        loaded={None:load_library(built['shared_library']['path'])}
        for name,old,new,witness in CONTROL_ROWS:
            verify_inputs(output,sources)
            control=build_control(output/'source-controls'/name,name,built,native_id)
            report['source_control_reports'][name]=identity(output/'source-controls'/name/'report.json')
            report['compiled_source_controls']+=1;report['completed_control_compiler_invocations']+=2;save()
            loaded[name]=load_library(control['shared_library']['path'])
        report['loaded_entry_addresses']={('original' if name is None else 'control:'+name):row[3]
            for name,row in loaded.items()}
        save()
        holders={};addresses={};intervals={};states={};reuse_count=0
        with gzip.open(output/'calls.jsonl.gz','xt') as trace,(output/'attempts.jsonl').open('x') as journal:
            for index,spec in enumerate(rows):
                verify_inputs(output,sources)
                library,function,reread,entry_address=loaded.get(spec.get('control'),loaded[None]);reread()
                roots=[];replacements=[]
                assert len(set(spec['root_ids']))==3
                for slot,(key,payload) in enumerate(zip(spec['root_ids'],spec['before'],strict=True)):
                    if key not in holders:
                        assert slot not in spec['reset_slots'];holders[key]=Root(payload)
                        root=holders[key];interval=(root.pointer-GUARD,root.pointer+root.size+GUARD)
                        assert all(interval[1]<=lo or hi<=interval[0] for lo,hi in intervals.values())
                        intervals[key]=interval;addresses[key]=root.pointer
                    else:
                        root=holders[key];reuse_count+=1
                        assert root.pointer==addresses[key]
                        assert decode_guarded(root.owner.raw,root.size)==states[key]
                        if slot in spec['reset_slots']:
                            assert slot in (0,1)
                            old,new=root.replace(payload)
                            replacements.append(dict(slot=slot,root_id=key,before=old.hex(),after=new.hex()))
                    assert decode_guarded(root.owner.raw,root.size)==payload
                    roots.append(root)
                before_raw=[root.owner.raw for root in roots]
                common=dict(index=index,label=spec['label'],kind=spec['kind'],control=spec.get('control'),
                    root_ids=list(spec['root_ids']),addresses=[root.pointer for root in roots],
                    entry_address=entry_address)
                before_fields=dict(lengths=list(spec['lengths']),allocation_bytes=[root.size for root in roots],
                    reset_slots=list(spec['reset_slots']),host_input_replacements=replacements,
                    before=[raw.hex() for raw in before_raw],saved_linux=spec.get('saved_linux'))
                report['native_entry_attempts']+=1
                report['attempted_categories'][spec['kind']]=report['attempted_categories'].get(spec['kind'],0)+1
                journal.write(json.dumps(dict(common,event='ATTEMPT',attempt_number=index+1,**before_fields),sort_keys=True)+'\n')
                journal.flush();save()
                argv=[value for root,length in zip(roots,spec['lengths'],strict=True) for value in (root.pointer,length)]
                result=int(function(*argv))
                # Real RETURN is counted before decoding or asserting any output.
                report['native_entry_returns']+=1
                report['returned_categories'][spec['kind']]=report['returned_categories'].get(spec['kind'],0)+1
                journal.write(json.dumps(dict(common,event='RETURN',return_number=index+1,result=result),sort_keys=True)+'\n')
                journal.flush();save()
                after_raw=[root.owner.raw for root in roots]
                record=dict(common,**before_fields,after=[raw.hex() for raw in after_raw],result=result,model=spec['model'])
                trace.write(json.dumps(record,sort_keys=True)+'\n');trace.flush()
                # Every allocation and its guards is retained before any check.
                after=tuple(decode_guarded(raw,root.size) for raw,root in zip(after_raw,roots,strict=True))
                errors=rejection_reasons(result,after,spec)
                if spec['kind']=='source-control':
                    assert after[:2]==spec['before'][:2] and after[2][128:]==spec['before'][2][128:]
                    assert errors,(spec['control'],'controlled defect was not detected')
                    report['rejected_source_controls']+=1
                else:assert errors==[],(spec['label'],errors)
                for key,payload in zip(spec['root_ids'],after,strict=True):states[key]=payload
                reread();verify_inputs(output,sources)
                report['verified_entries']+=1
                report['verified_categories'][spec['kind']]=report['verified_categories'].get(spec['kind'],0)+1
                save()
        assert report['native_entry_attempts']==report['native_entry_returns']==report['verified_entries']==len(rows)
        assert report['attempted_categories']==report['returned_categories']==report['verified_categories']==planned['categories']
        assert report['compiled_source_controls']==report['rejected_source_controls']==len(CONTROL_ROWS)
        assert report['completed_control_compiler_invocations']==2*len(CONTROL_ROWS)
        assert reuse_count==planned['actual_address_reuse_obligations'] and len(holders)==planned['unique_root_allocations']
        checked_native(native_id['path']);verify_inputs(output,sources)
        for loaded_row in loaded.values():loaded_row[2]()
        report.update(status='OBSERVED_PENDING_REPLAY',actual_root_reuses=reuse_count,
            retained_root_allocations=len(holders),artifacts=artifact_manifest(output));save()
        replay=verify_saved(output)
        report.update(status='PASS',complete_readback=replay,normal_linux_saved_comparison_qualified=bool(linux_rows));save()
        assert verify_saved(output)==replay
        return report
    except BaseException as error:
        report.update(status='FAIL',normal_linux_saved_comparison_qualified=False,error=repr(error),traceback=traceback.format_exc())
        try:report['artifacts']=artifact_manifest(output);save()
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise

def verify_saved(path):
    """Complete saved-byte replay; no formatter entry or compiler is invoked."""
    path=Path(path).resolve();output=path if path.is_dir() else path.parent
    assert path==output or path==output/'report.json'
    report=json.loads((output/'report.json').read_bytes())
    assert report['schema']==SCHEMA and report['status'] in ('OBSERVED_PENDING_REPLAY','PASS')
    assert report['output']==str(output)
    for key,value in scope().items():assert report[key]==value
    assert artifact_manifest(output)==report['artifacts']
    verify_inputs(output,report['source_inputs'])
    for row in report['tools'].values():assert identity(row['path'])==row
    built,native_id=checked_native(report['native_report']['path']);assert native_id==report['native_report']
    assert report['source_binding']==built['binding'] and report['original_graph']==built['graph']
    assert report['original_native_text_binding']==built['native_text_binding']
    assert report['original_native_stack']==built['stack']
    seed=(output/'seed.bin').read_bytes();assert seed==SEED
    linux_rows=[];external=report['external_saved_comparison']
    if external is not None:
        actual,observations,records=saved_comparison(external['comparison_report']['path'],prior_receipt=external)
        linux_rows=linux_comparison_cases(seed,observations,records)
        command_dir=output/'external-saved-verifier'
        command=json.loads((command_dir/'command.json').read_bytes())
        status=json.loads((command_dir/'status.json').read_bytes())
        assert command==dict(argv=external['argv'],cwd=external['cwd'],timeout_seconds=600,status='STARTED')
        assert status['argv']==external['argv'] and status['cwd']==external['cwd']
        assert status['status']=='RETURNED' and status['returncode']==0 and status['timeout_seconds']==600
        assert sha((command_dir/'stdout').read_bytes())==external['stdout_sha256']
        assert (command_dir/'stderr').read_bytes()==b'' and external['stderr_sha256']==sha(b'')
    rows=execution_cases(seed,linux_rows);planned=inventory(rows)
    assert report['planned']==planned==json.loads((output/'case-inventory.json').read_bytes())
    assert json.loads((output/'oracle-controls.json').read_bytes())==oracle_controls(campaign(seed))
    assert report['native_entry_attempts']==report['native_entry_returns']==report['verified_entries']==len(rows)
    assert report['attempted_categories']==report['returned_categories']==report['verified_categories']==planned['categories']
    assert report['compiled_source_controls']==report['rejected_source_controls']==len(CONTROL_ROWS)
    assert report['completed_control_compiler_invocations']==2*len(CONTROL_ROWS)
    assert set(report['source_control_reports'])=={row[0] for row in CONTROL_ROWS}
    for name,row in report['source_control_reports'].items():
        assert row==identity(output/'source-controls'/name/'report.json')
        control=json.loads(Path(row['path']).read_bytes());assert control['name']==name
        verify_control(control,built,native_id);assert identity(row['path'])==row
    assert set(report['loaded_entry_addresses'])=={'original'}|{'control:'+row[0] for row in CONTROL_ROWS}
    for address in report['loaded_entry_addresses'].values():assert isinstance(address,int) and 0<address<MASK
    states={};addresses={};intervals={};reuse_count=payload=guards=controls=0;counts=Counter()
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for index,spec in enumerate(rows):
            line=next(stream,None);assert line is not None;record=json.loads(line)
            assert type(record['result']) is int and 0<=record['result']<=MASK
            control=spec.get('control');entry_key='original' if control is None else 'control:'+control
            common=dict(index=index,label=spec['label'],kind=spec['kind'],control=control,
                root_ids=list(spec['root_ids']),addresses=record['addresses'],
                entry_address=report['loaded_entry_addresses'][entry_key])
            for name,value in common.items():assert record[name]==value
            assert record['lengths']==list(spec['lengths']) and record['reset_slots']==list(spec['reset_slots'])
            assert record['allocation_bytes']==list(map(len,spec['before']))
            assert record['model']==spec['model'] and record['saved_linux']==spec.get('saved_linux')
            before=[];after=[];wanted_replacements=[]
            assert len(record['addresses'])==len(record['before'])==len(record['after'])==3
            for slot,(key,size,address) in enumerate(zip(spec['root_ids'],record['allocation_bytes'],record['addresses'],strict=True)):
                assert isinstance(address,int) and GUARD<address<=MASK-size-GUARD
                b=decode_guarded(record['before'][slot],size);a=decode_guarded(record['after'][slot],size)
                if key in states:
                    assert address==addresses[key];reuse_count+=1
                    if slot in spec['reset_slots']:
                        assert slot in (0,1)
                        old=b'\x69'*GUARD+states[key]+b'\xb7'*GUARD
                        new=b'\x69'*GUARD+spec['before'][slot]+b'\xb7'*GUARD
                        wanted_replacements.append(dict(slot=slot,root_id=key,before=old.hex(),after=new.hex()))
                    else:assert b==states[key]
                else:
                    assert slot not in spec['reset_slots']
                    interval=(address-GUARD,address+size+GUARD)
                    assert all(interval[1]<=lo or hi<=interval[0] for lo,hi in intervals.values())
                    addresses[key]=address;intervals[key]=interval
                assert b==spec['before'][slot]
                before.append(b);after.append(a);states[key]=a;payload+=size;guards+=2*GUARD
            assert record['host_input_replacements']==wanted_replacements
            before_fields=dict(lengths=record['lengths'],allocation_bytes=record['allocation_bytes'],
                reset_slots=record['reset_slots'],host_input_replacements=wanted_replacements,
                before=record['before'],saved_linux=spec.get('saved_linux'))
            attempt=json.loads(next(journal));returned=json.loads(next(journal))
            assert attempt==dict(common,event='ATTEMPT',attempt_number=index+1,**before_fields)
            assert returned==dict(common,event='RETURN',return_number=index+1,result=record['result'])
            errors=rejection_reasons(record['result'],tuple(after),spec)
            if control is None:assert errors==[],(spec['label'],errors)
            else:
                assert tuple(after[:2])==spec['before'][:2] and after[2][128:]==spec['before'][2][128:]
                assert errors;controls+=1
            counts[spec['kind']]+=1
        assert next(stream,None) is None and next(journal,None) is None
    assert dict(counts)==planned['categories'] and controls==len(CONTROL_ROWS)
    assert reuse_count==planned['actual_address_reuse_obligations']==report['actual_root_reuses']==EXPECTED_ROOT_REUSES
    assert len(states)==planned['unique_root_allocations']==report['retained_root_allocations']
    assert payload==planned['payload_bytes'] and guards==planned['guard_bytes']
    answer=dict(status='SAVED_FORMATTER_OBSERVATIONS_VERIFIED',complete_entries=len(rows),
        categories=dict(counts),baseline_entries=len(campaign(seed)),source_control_entries=controls,
        saved_linux_formatter_entries=len(linux_rows),actual_root_reuses=reuse_count,
        destination_root_reuses_without_host_reset=planned['destination_root_reuses_without_host_reset'],
        explicit_read_input_refreshes=planned['explicit_read_input_refreshes'],
        distinct_allocations=len(states),complete_payload_bytes=payload,complete_guard_bytes=guards,
        complete_before_and_after_payload_bytes=2*payload,original_native_binding_reverified=True,
        complete_siginfo_and_read_inputs_compared=True,six_u32_bytes=24,preserved_bytes=104,
        all_refusals_preserve_complete_destination=True,explicit_host_input_refreshes_replayed=True,
        normal_linux_saved_comparison_qualified=bool(linux_rows),
        actual_linux_uname=None if external is None else external['actual_linux_uname'],
        formatter_entries_added=0,compiler_invocations_added=0,original_step_entries_added=0,
        linux_wait_syscalls_added=0,guest_executions=0,pinned_kernel_executed=False)
    if report['status']=='PASS':
        assert report['normal_linux_saved_comparison_qualified']==bool(linux_rows)
        assert report['complete_readback']==answer
    return answer

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--normal-linux-comparison-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.native_report is None and args.output is None
        assert not args.prepare_only and args.normal_linux_comparison_report is None
        print(json.dumps(verify_saved(args.verify_only),sort_keys=True));return
    assert args.output is not None
    if args.prepare_only:
        assert args.native_report is None
        report=prepare(args.output,args.normal_linux_comparison_report)
    else:
        assert args.native_report is not None
        report=run(args.output,args.native_report,args.normal_linux_comparison_report)
    print(json.dumps(dict(status=report['status'],report=str(args.output/'report.json'),
        native_entry_attempts=report['native_entry_attempts'],native_entry_returns=report['native_entry_returns'],
        runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
