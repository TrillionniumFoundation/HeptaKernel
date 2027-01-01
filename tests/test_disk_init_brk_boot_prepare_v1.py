#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-root cold-boot oracle, source execution, native calls and saved replay."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import signal
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('qualification requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_brk_boot_prepare_v1 as author
import disk_init_brk_policy_v1_reference as policy
import test_disk_init_shared_config_v2 as config

SCHEMA='heptakernel.disk-init-brk-boot-prepare-host.v1'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
MAX=(1<<64)-1
EINVAL,EBUSY=MAX-21,MAX-15
CLEAR=((256,4096),(8192,40960))

def fixture(image=None,request=(0x200000,0x180000,0x400000,1)):
    status,roots=config.wanted(config.fixture(request=request))
    assert status==0
    return (policy.accepted_image() if image is None else image,roots[0])

def expected(before,lengths):
    image,state=before
    if not (176<=lengths[0]<=65536 and lengths[1]==65600):return EINVAL,tuple(before)
    assert tuple(map(len,before))==tuple(lengths)
    base,root,end=(policy.word(state,at) for at in (64,32,24))
    if not config.geometry(base,root,end):return EINVAL,tuple(before)
    configured=config.wanted(config.fixture(request=(base,root,end,1)))
    assert configured[0]==0
    if state[:256]!=configured[1][0][:256]:return EINVAL,tuple(before)
    if any(any(state[a:b]) for a,b in CLEAR):return EBUSY,tuple(before)
    status,boot=policy.boot_expected((image,state[1280:1408]),(len(image),128))
    if status:return status,tuple(before)
    result=bytearray(state)
    result[1280:1408]=boot[1]
    code_begin,data_begin=policy.word(image,80),policy.word(image,136)
    result[1168:1208]=struct.pack('<5Q',code_begin,code_begin+policy.word(image,104),
        data_begin,data_begin+policy.word(image,160),policy.word(state,232))
    return 0,(image,bytes(result))

def cases():
    rows=[]
    for original in policy.boot_cases():
        image,policy_owner=original['before'];image_length,policy_length=original['lengths']
        if policy_length!=128:continue
        _,state=fixture(image)
        state=state[:1280]+policy_owner+state[1408:]
        rows.append(dict(id='policy-'+original['id'],before=(image,state),lengths=(image_length,65600)))
    before=fixture()
    for at in range(256):
        state=bytearray(before[1]);state[at]^=1
        rows.append(dict(id=f'config-byte-{at}',before=(before[0],bytes(state)),lengths=(len(before[0]),65600)))
    for at in sorted({256,383,384,751,752,815,816,975,976,1167,1168,1199,1200,1207,1208,
                      1215,1216,1279,1408,1575,1584,1743,4095,8192,8735,8736,9279,9280,
                      12287,12288,16383,16384,16927,16928,20479,20480,24575,24576,32767,32768,40959}):
        state=bytearray(before[1]);state[at]=0x81
        rows.append(dict(id=f'cold-byte-{at}',before=(before[0],bytes(state)),lengths=(len(before[0]),65600)))
    for at in (4096,8191,40960,53247,53248,53311,53312,65599):
        state=bytearray(before[1]);state[at]^=0x81
        rows.append(dict(id=f'preserved-byte-{at}',before=(before[0],bytes(state)),lengths=(len(before[0]),65600)))
    for request in ((0x100000,0x111000,0x117000,1),(0x106000,0x100000,0x117000,1),
                    (0x5ce000,0x100000,0x5df000,1)):
        roots=fixture(request=request)
        rows.append(dict(id=f'geometry-{request[0]}',before=roots,lengths=tuple(map(len,roots))))
    for length in (0,1,65599,65601,(1<<32)+65600,(1<<63)+65600,MAX):
        rows.append(dict(id=f'system-shape-{length}',before=before,lengths=(len(before[0]),length)))
    status,prepared=expected(before,tuple(map(len,before)));assert status==0
    rows.append(dict(id='repeated-preparation',before=prepared,lengths=tuple(map(len,prepared))))
    assert len({r['id'] for r in rows})==len(rows)
    return rows

class SourceModel(config.Model):
    """Execute ordinary HIA; only the imported, separately qualified policy is a model."""
    def __init__(self,source,provider=None):
        super().__init__([source],None)
        self.policy_provider=provider or policy.boot_expected
        self.loans=[]
        self.compiled={}
        for name,(entry,blocks) in self.functions.items():
            translated={}
            for label,(parameters,lines) in blocks.items():
                instructions=[]
                for line in lines:
                    if line.startswith('ret('):instructions.append(('ret',line[4:-1]));continue
                    match=re.fullmatch(r'jump (\w+)\((.*?)\)',line)
                    if match:instructions.append(('jump',match[1],match[2].split(',') if match[2] else []));continue
                    match=re.fullmatch(r'branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)',line)
                    if match:
                        instructions.append(('branch',match[1],match[2],match[3].split(',') if match[3] else [],
                                             match[4],match[5].split(',') if match[5] else []));continue
                    match=re.fullmatch(r'(?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?',line)
                    assert match,line
                    out,typ,discard,op,args,attr=match.groups()
                    instructions.append(('op',out,typ,op,args.split(',') if args else [],json.loads(attr) if attr else {}))
                translated[label]=(parameters,instructions)
            self.compiled[name]=(entry,translated)

    def run(self,name,args):
        if name==author.PROVIDER:
            self.calls+=1
            status,after=self.policy_provider(tuple(bytes(x) for x in args),tuple(map(len,args)))
            assert after[0]==bytes(args[0])
            args[1][:]=after[1]
            return status
        entry,blocks=self.compiled[name];label=entry;values=args
        while True:
            parameters,instructions=blocks[label]
            env=dict(zip(parameters,values,strict=True));transfer=None
            for instruction in instructions:
                self.steps+=1;assert self.steps<2000000
                kind=instruction[0]
                if kind=='ret':return env[instruction[1]]
                if kind=='jump':
                    transfer=(instruction[1],[env[x] for x in instruction[2]]);break
                if kind=='branch':
                    label,args=(instruction[2],instruction[3]) if env[instruction[1]] else (instruction[4],instruction[5])
                    transfer=(label,[env[x] for x in args]);break
                _,out,typ,op,args,attr=instruction
                value=self.operation(op,[env[x] for x in args],attr,typ)
                if out:env[out]=value
            assert transfer is not None
            label,values=transfer

    def operation(self,op,args,attr,typ):
        if op in ('borrow.read','borrow.mut_range'):
            parent=args[0]
            assert not any(owner is parent for _,owner in self.loans)
            if op=='borrow.read':view=memoryview(parent).toreadonly()
            else:
                assert 0<=args[1]<=args[1]+args[2]<=len(parent)
                view=memoryview(parent)[args[1]:args[1]+args[2]]
            self.loans.append((view,parent));return view
        if op=='loan.end':
            found=[index for index,(view,owner) in enumerate(self.loans) if view is args[0]]
            assert len(found)==1
            self.loans.pop(found[0]);return None
        if op in ('buffer.load','buffer.store','buffer.len'):
            assert not any(owner is args[0] for _,owner in self.loans),'parent accessed during loan'
        return super().operation(op,args,attr,typ)

def source_check():
    for path,raw in author.generated().items():assert (ROOT/path).read_bytes()==raw
    source=(ROOT/author.SOURCE).read_text()
    selected={'policy-boot-basic','policy-data-filesz-0','policy-data-filesz-16384','policy-header-byte-0',
              'cold-byte-256','cold-byte-40959','repeated-preparation','preserved-byte-65599'}
    rows=[row for row in cases() if row['id'] in selected or row['id'].startswith('config-byte-')]
    observations=[]
    for row in rows:
        model=SourceModel(source);roots=[bytearray(x) for x in row['before']]
        status=model.run(author.EXPORT,roots)
        actual=(status,tuple(bytes(x) for x in roots))
        assert actual==expected(row['before'],row['lengths']),row['id']
        assert not model.loans
        observations.append(dict(id=row['id'],status=status,provider_model_calls=model.calls,source_steps=model.steps))
    private=[]
    for status in (1<<32,1<<63,MAX,MAX-7):
        roots=[bytearray(x) for x in fixture()]
        before=tuple(bytes(x) for x in roots)
        model=SourceModel(source,lambda raw,lengths,status=status:(status,raw))
        assert model.run(author.EXPORT,roots)==status and tuple(bytes(x) for x in roots)==before
        assert not model.loans
        private.append(status)
    return dict(status='SOURCE_MODEL_PASS',cases=observations,complete_width_private_statuses=private,
                subject_compilations=0,native_target_calls=0,guest_executions=0)

def store_root(output,raw):
    digest=sha(raw);path=output/'roots'/digest
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists():assert path.read_bytes()==raw
    else:path.write_bytes(raw)
    return dict(sha256=digest,bytes=len(raw),path=str(path))

def read_root(row):
    raw=Path(row['path']).read_bytes()
    assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    return raw

def save(path,value):
    path=Path(path);temporary=path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n');temporary.replace(path)

def load_function(library):
    handle=ctypes.CDLL(str(library));function=getattr(handle,author.EXPORT)
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
    function.restype=ctypes.c_uint64
    return handle,function

def ordinary_call(function,before,lengths):
    owners=[ctypes.create_string_buffer(raw,max(1,len(raw))) for raw in before]
    status=int(function(ctypes.addressof(owners[0]),lengths[0],ctypes.addressof(owners[1]),lengths[1]))
    return status,tuple(bytes(owner.raw[:len(raw)]) for owner,raw in zip(owners,before,strict=True))

def guarded_call(library,before,lengths,output,null_role=None):
    """One real call in a reaped child, with exact ends and read-only ELF pages."""
    pid=os.fork()
    if pid==0:
        try:
            signal.signal(signal.SIGALRM,signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM});signal.alarm(15)
            handle,function=load_function(library);libc=ctypes.CDLL(None)
            libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
            libc.mprotect.restype=ctypes.c_int
            page=mmap.PAGESIZE;maps=[];addresses=[]
            for index,raw in enumerate(before):
                if index==null_role:addresses.append(0);maps.append(None);continue
                pages=(len(raw)+page-1)//page
                owner=mmap.mmap(-1,(pages+2)*page,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                start=ctypes.addressof(ctypes.c_ubyte.from_buffer(owner))
                address=start+page+pages*page-len(raw)
                ctypes.memmove(address,raw,len(raw))
                assert libc.mprotect(start,page,0)==0
                assert libc.mprotect(start+page+pages*page,page,0)==0
                if index==0:assert libc.mprotect(start+page,pages*page,mmap.PROT_READ)==0
                maps.append(owner);addresses.append(address)
            status=int(function(addresses[0],lengths[0],addresses[1],lengths[1]))
            after=[raw if index==null_role else ctypes.string_at(addresses[index],len(raw))
                   for index,raw in enumerate(before)]
            save(output,dict(status=status,after=[raw.hex() for raw in after]))
            os._exit(0)
        except BaseException as error:
            save(output,dict(error=repr(error)));os._exit(1)
    actual,wait_status=os.waitpid(pid,0)
    assert actual==pid and os.WIFEXITED(wait_status) and os.WEXITSTATUS(wait_status)==0,wait_status
    result=json.loads(Path(output).read_bytes())
    assert 'error' not in result,result
    return result['status'],tuple(bytes.fromhex(raw) for raw in result['after'])

def planned_calls():
    all_rows=cases();by_id={row['id']:row for row in all_rows}
    plan=[('correct',row,{}) for row in all_rows]
    for name in ('policy-boot-basic','policy-header-byte-0','cold-byte-40959','config-byte-255'):
        plan.append(('correct',{**by_id[name],'id':'guard-'+name},dict(guarded=True)))
    for role in (0,1):
        roots=fixture();lengths=list(map(len,roots));lengths[role]=MAX
        plan.append(('correct',dict(id=f'null-invalid-shape-{role}',before=roots,lengths=lengths),
                     dict(guarded=True,null_role=role)))
    controls={'data-filesz-for-memsz':'policy-boot-basic','heap-minimum-for-ceiling':'policy-boot-basic',
              'ignore-cold-half':'cold-byte-256','ignore-final-config-word':'config-byte-248',
              'truncate-private-status':'policy-header-byte-0'}
    for variant,name in controls.items():plan.append((variant,by_id[name],dict(wrong=True)))
    plan.append(('full-width-provider-probe',by_id['policy-header-byte-0'],dict(full_width_probe=True)))
    return plan

def native(build_report,output):
    import disk_init_brk_boot_prepare_v1_build_support as build
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',build_report=build.identity(build_report),output=str(output),
                calls=dict(attempted=0,known_returns=0,complete_observations=0),observations=[],
                guest_executions=0,physical_backend_calls=0,default_runtime_adopted=False)
    report=json.loads(Path(build_report).read_bytes());build.verify(report)
    handles={};functions={}
    for variant,row in report['modules'].items():
        handles[variant],functions[variant]=load_function(row['library']['path'])
    journal=output/'journal.jsonl'
    def event(stage,call_id,**extra):
        with journal.open('a') as stream:
            stream.write(json.dumps(dict(stage=stage,id=call_id,**extra),sort_keys=True)+'\n')
            stream.flush();os.fsync(stream.fileno())
    def observe(variant,row,*,guarded=False,null_role=None,wrong=False,full_width_probe=False):
        before=tuple(row['before']);lengths=tuple(row['lengths']);call_id=f'{variant}:{row["id"]}'
        prior=[store_root(output,raw) for raw in before]
        result['calls']['attempted']+=1;event('attempt',call_id,variant=variant,before=prior,lengths=lengths)
        save(output/'report.json',result)
        if guarded:
            status,after=guarded_call(report['modules'][variant]['library']['path'],before,lengths,
                                      output/f'guard-{result["calls"]["attempted"]}.json',null_role)
        else:status,after=ordinary_call(functions[variant],before,lengths)
        result['calls']['known_returns']+=1;event('return',call_id,status=status)
        actual=(status,after)
        wanted=(1<<32,before) if full_width_probe else expected(before,lengths)
        if wrong:assert actual!=wanted,call_id
        else:assert actual==wanted,call_id
        observation=dict(id=call_id,variant=variant,before=prior,after=[store_root(output,raw) for raw in after],
            lengths=lengths,status=status,guarded=guarded,null_role=null_role,
            wrong_control=wrong,full_width_probe=full_width_probe)
        result['observations'].append(observation);result['calls']['complete_observations']+=1
        event('observation',call_id,observation=observation)
    try:
        plan=planned_calls()
        for variant,row,options in plan:observe(variant,row,**options)
        build.verify(report)
        result.update(status='PASS',journal=build.identity(journal),
                      wrong_controls_detected=sorted(variant for variant,row,options in plan if options.get('wrong')))
        save(output/'report.json',result)
        replay(output/'report.json')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',result)
    return result

def replay(report_path):
    import disk_init_brk_boot_prepare_v1_build_support as build
    result=json.loads(Path(report_path).read_bytes())
    assert result['schema']==SCHEMA and result['status']=='PASS'
    assert build.identity(result['build_report']['path'])==result['build_report']
    build.verify(json.loads(Path(result['build_report']['path']).read_bytes()))
    assert build.identity(result['journal']['path'])==result['journal']
    events=[json.loads(line) for line in Path(result['journal']['path']).read_text().splitlines()]
    plan=planned_calls()
    assert len(events)==3*len(result['observations'])==3*len(plan)
    for index,(row,(variant,case,options)) in enumerate(zip(result['observations'],plan,strict=True)):
        assert row['id']==f'{variant}:{case["id"]}' and row['variant']==variant
        assert row['lengths']==list(case['lengths'])
        assert (row['guarded'],row['null_role'],row['wrong_control'],row['full_width_probe'])==(
            options.get('guarded',False),options.get('null_role'),options.get('wrong',False),options.get('full_width_probe',False))
        group=events[3*index:3*index+3]
        assert [event['stage'] for event in group]==['attempt','return','observation']
        assert all(event['id']==row['id'] for event in group)
        assert group[0]['before']==row['before'] and group[0]['lengths']==row['lengths']
        assert group[1]['status']==row['status'] and group[2]['observation']==row
        before=tuple(read_root(root) for root in row['before']);after=tuple(read_root(root) for root in row['after'])
        assert before==case['before']
        wanted=(1<<32,before) if row['full_width_probe'] else expected(before,row['lengths'])
        assert ((row['status'],after)!=wanted) if row['wrong_control'] else ((row['status'],after)==wanted)
    assert set(result['calls'].values())=={len(result['observations'])}
    assert result['wrong_controls_detected']==sorted(variant for variant,case,options in plan if options.get('wrong'))
    assert result['guest_executions']==result['physical_backend_calls']==0
    return dict(status='PASS',saved_observations=len(result['observations']),new_target_calls=0,new_guests=0)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--replay-report',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.replay_report:result=replay(args.replay_report)
    elif args.build_report:
        assert args.output is not None
        result=native(args.build_report,args.output)
    else:
        result=source_check()
        if args.output:
            assert not args.output.exists();args.output.parent.mkdir(parents=True,exist_ok=True);save(args.output,result)
    print(json.dumps({key:value for key,value in result.items() if key not in ('cases','observations')},sort_keys=True))

if __name__=='__main__':main()
