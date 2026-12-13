#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native caller and retained FIONREAD owner on guarded ordinary arrays.

Planning/physical transfer use bounded doubles; no privilege executes here.
"""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned FIONREAD checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_usercopy_frame as prior
import disk_init_owned_fionread_runtime_support as oracle
import disk_init_usercopy_frame_build_support as native
import disk_init_usercopy_providers_build_support as providers
import userviews_contract as contract
M=(1<<64)-1
words,sha,identity=prior.words,native.sha,native.identity


def cases():
    for mode in (1,2,3):
        for append in (0,1024):
            for address in (0x40200017,0x40200ffd,0x40007ffe,0x40002fff):
                for prefix in range(5):
                    yield dict(label=f'mode-{mode}-append-{append}-{address:x}-prefix-{prefix}',
                        mode=mode,append=append,address=address,prefix=prefix)
    for size in (0,1,8,4096):
        for cursor in (0,1,8,4095,4096,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<63)-1):
            yield dict(label=f'signed32-{size}-{cursor}',size=size,cursor=cursor,address=0x40200ffe)
    for address in (0x600000,0x600001,0x600ffc,0x600ffd,0x600ffe,0x600fff):
        yield dict(label=f'legacy-{address:x}',address=address)
    for address in (0,0x5ffffd,0x5ffffe,0x5fffff,0x601000,0x40008000,0x40240000,
                    0x100600080,0x140200080,1<<47,1<<63,M):
        yield dict(label=f'full-width-pointer-{address:x}',address=address,planner_error=-14)
    for fd in (0,1,2,7,8,0xffffffff,0x1234567800000001):
        for cmd in (21531,0xaabbccdd0000541b,0,0x541a,M):
            yield dict(label=f'order-{fd:x}-{cmd:x}',fd=fd,command=cmd,address=0,planner_error=-14)
    for high in (1<<32,1<<63,0xffffffff00000000):
        for name,value in (('fd',high),('command',high|21531),('nr',high|16)):
            registers=dict(fd=0,command=21531,nr=16);registers[name]=value
            yield dict(label=f'independent-{name}-alias-{high:x}',address=0x40200ffe,**registers)
    for cmd in (0,0x1234,0xffffffff):
        for address in (0x600080,0x40200040,0,1<<63,0x140200080):
            yield dict(label=f'unknown-command-{cmd:x}-pointer-{address:x}',command=cmd,address=address,planner_error=-14)
    for high in (1<<32,1<<63,0xffffffff00000000):
        for cmd in (0,0x1234,0xffffffff):
            for address in (0,0x40200040):
                yield dict(label=f'unknown-high-command-{high|cmd:x}-{address:x}',command=high|cmd,address=address,planner_error=-14)
    for fd in (2,7,8,0xffffffff,(1<<32)|7,(1<<63)|7,0xffffffff00000007,
               (1<<32)|8,(1<<63)|8,0xffffffff00000008):
        for cmd in (0,0x1234,0xffffffff):
            for address in (0,1<<63):
                yield dict(label=f'bad-fd-before-unknown-{fd:x}-{cmd:x}-{address:x}',
                    fd=fd,command=cmd,address=address,planner_error=-14)
    changes=[('selected-reserved',24,1),('selected-tag',256,99),('unrelated-reserved',3*32+24,1),
        ('ofd-count',384+40,99),('ofd-flags',384+32,1),('negative-cursor',384+16,1<<63),
        ('too-large-size',776,4097),('ofd-generation-max',384,M),('inode-generation-max',768,M),
        ('pin-magic',8992,0),('pin-epoch',9000,M),('pin-active',9008,M),('pin-version',9016,M)]
    for label,offset,value in changes:
        for cmd in (21531,0):yield dict(label=f'{label}-cmd-{cmd}',change=[offset,value],command=cmd)
    for error in (-22,-5,-14,-34,1,4,M):yield dict(label=f'planner-error-{error}',planner_error=error)
    for prefix in (5,4096,M):yield dict(label=f'oversized-prefix-{prefix}',prefix=prefix)
    for transferred in (0,1,2,3,5,-5,-14,-22,-16,M):yield dict(label=f'inconsistent-terminal-{transferred}',transferred=transferred)
    for at in (0,8,16,24):yield dict(label=f'stopped-{at}',process_word=at,status=17)
    for i,size in enumerate((160,4096,prior.CONTEXT_BYTES)):
        for amount in (0,size-1,size+1):
            lengths=[160,4096,prior.CONTEXT_BYTES];lengths[i]=amount
            yield dict(label=f'shape-{i}-{amount}',lengths=lengths,status=1)
    for name,value,status in [('cs',0x18,3),('ss',0x10,3),('rip',0,4),('rsp',0,4),('flags',2,5),('rcx',0,6),('r11',0,6)]:
        yield dict(label=f'frame-{name}',frame_word=[name,value],status=status,adapter_reset=True)


def run_case(case,function,library):
    address=case.get('address',0x40200040);prefix=case.get('prefix',4)
    registers=dict(zip(prior.RAW,struct.unpack('<20Q',prior.frame(16,address)),strict=True))
    registers.update(rax=case.get('nr',0x1234567800000010),rdi=case.get('fd',0),rsi=case.get('command',0xaabbccdd0000541b),rdx=address)
    if 'frame_word' in case:registers[case['frame_word'][0]]=case['frame_word'][1]
    raw=words(*(registers[n] for n in prior.RAW));saved=words(*(registers[n] for n in prior.SAVED))
    user=bytes((29*i+71)&255 for i in range(4096))
    context=bytearray((43*i+37)&255 for i in range(prior.CONTEXT_BYTES));context[prior.PROCESS:prior.PROCESS+32]=bytes(32)
    model=oracle.graph.layout(mode=case.get('mode',3),cursor=case.get('cursor',3),size=case.get('size',8),alias=1,append=case.get('append',0))
    state=oracle.graph.state_of(model)
    if 'change' in case:state=oracle.graph.with_word(state,*case['change'])
    context[prior.STATE:prior.STATE+9024]=state
    if 'process_word' in case:context[prior.PROCESS+case['process_word']:prior.PROCESS+case['process_word']+8]=words(1)
    before=[raw,user,bytes(context)];after=[bytearray(x) for x in before]
    destination=bytes((67*i+19)&255 for i in range(64));wanted_destination=bytearray(destination)
    rootset=[prior.Guarded(data,guard) for data,guard in zip(before,(0x91,0x37,0xd5),strict=True)]
    output=prior.Guarded(destination,0x48);fp,up,cp=[r.pointer for r in rootset]
    plan=bytearray((13*i+19)&255 for i in range(192));plan[40:48]=words(prefix)
    request=words(int.from_bytes(b'HKUCQ001','little'),1,1,address,4,0,0,0)
    planner_error=case.get('planner_error',0);transferred=case.get('transferred',4)
    result=owner_result=outer_owner_result=None;metadata=None;order=[];entered='status' not in case;published=False
    if entered:
        after[2][prior.SAVED_AT:prior.SAVED_AT+128]=saved;after[2][prior.REQUEST:prior.REQUEST+136]=saved+bytes(8)
        owner_result,metadata=oracle.remaining(saved,state)
        result=outer_owner_result=oracle.ioctl_result(owner_result)
        if result==0:
            after[2][prior.STAGE:prior.STAGE+4]=metadata
            if 0x600000<=address<0x601000:
                if address<=0x600ffc:after[1][address-0x600000:address-0x600000+4]=metadata;published=True
                else:result=-14
            else:
                order.append(4);after[2][prior.PLAN_REQUEST:prior.PLAN_REQUEST+64]=request
                if planner_error:result=planner_error if planner_error in (-22,-5,-14) else -5
                else:
                    after[2][prior.PLAN:prior.PLAN+192]=plan
                    if prefix>4:result=-5
                    elif prefix<4:result=-14
                    else:
                        order.append(5);wanted_destination[17:21]=metadata;published=True
                        result=0 if transferred==4 else -5
        after[2][prior.ADAPTER:prior.ADAPTER+16]=words(1,result);after[0][112:120]=words(result)
    elif case.get('adapter_reset'):after[2][prior.ADAPTER:prior.ADAPTER+16]=bytes(16)
    errors=[];calls=[]
    @prior.CALLBACK
    def callback(identifier,*args):
        try:
            args=[v or 0 for v in args];calls.append(identifier)
            assert C.string_at(cp+prior.REQUEST,136)==saved+bytes(8),'private packet not restored before transport'
            assert C.string_at(cp+prior.SAVED_AT,128)==saved and C.string_at(cp+prior.STATE,9024)==state
            assert C.string_at(cp+prior.STAGE,4)==metadata
            if identifier==4:
                assert args==[cp+prior.PLAN_REQUEST,64,cp,65600,cp+prior.PLAN,192] and C.string_at(args[0],64)==request
                if not planner_error:C.memmove(args[4],bytes(plan),192)
                return planner_error&M
            if identifier==5:
                assert prefix==4 and args==[cp+prior.PLAN,192,cp,65600,cp+prior.STAGE,4096] and C.string_at(args[0],192)==plan
                C.memmove(output.pointer+17,metadata,4);return transferred&M
            raise AssertionError(('unexpected import',identifier))
        except BaseException as error:errors.append(repr(error));return (-5)&M
    library.install_observer(callback);lengths=case.get('lengths',[160,4096,prior.CONTEXT_BYTES])
    status=int(function(fp,lengths[0],up,lengths[1],cp,lengths[2]))
    assert not errors,(case,errors)
    assert status==case.get('status',0) and calls==order,(case,status,calls,order)
    actual=[root.read() for root in rootset];actual_output=output.read()
    for i,(got,wanted) in enumerate(zip(actual,map(bytes,after),strict=True)):
        assert got==wanted,(case,'whole-root',i,next((j for j,(a,b) in enumerate(zip(got,wanted)) if a!=b),None),result)
    assert actual_output==wanted_destination,(case,'complete-owned-output')
    if entered and result==-14:assert actual[1]==user and actual_output==destination
    if entered and owner_result==-95:
        assert result==-25 and actual[0][112:120]==words(-25) and calls==[]
        assert actual[1]==user and actual_output==destination
        assert actual[2][prior.STAGE:prior.STAGE+4096]==before[2][prior.STAGE:prior.STAGE+4096]
    return dict(case=case,status='PASS',result=result,owner_result=owner_result,outer_owner_result=outer_owner_result,
        actual_return_u64=struct.unpack_from('<Q',actual[0],112)[0],calls=calls,native_owner_entered=entered,output_published=published,
        complete_root_bytes_compared=sum(map(len,actual))+len(actual_output),before_sha256=list(map(sha,before+[destination])),
        after_sha256=list(map(sha,actual+[actual_output])),saved_hex=saved.hex(),output_before_hex=destination.hex(),
        output_after_hex=actual_output.hex(),remaining_hex=None if metadata is None else metadata.hex())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('native-report','owner-report','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();built=native.verify(json.loads(a.native_report.read_bytes()));owner=providers._verify_fionread(json.loads(a.owner_report.read_bytes()))
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-fionread-caller.v1',status='FAIL',runtime_qualified=False,actual_privileged_calls=0,
        guest_executions=0,full_linux_acceptance='HOLD',native_report=identity(a.native_report),owner_report=identity(a.owner_report),original_owner_object=owner['native'])
    sources=set(native.source_paths())|{providers.fionread_owner.SOURCE,providers.fionread_owner.ORIGINAL}
    sources.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
        if getattr(m,'__file__',None) and Path(m.__file__).resolve().is_relative_to(ROOT) and Path(m.__file__).is_file())
    report['source_inputs']={str(q.relative_to(ROOT)):identity(q) for q in sorted(sources)}
    try:
        for name,row in report['source_inputs'].items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);data=(ROOT/name).read_bytes()
            assert sha(data)==row['sha256'];target.write_bytes(data)
        report['tools']={n:identity(Path(shutil.which(n)).resolve()) for n in ('cc','ld')}
        report['tools']['python']=identity(sys.executable);report['commands']=[]
        doubles,count=re.subn(r'uint32_t vfs_fionread_syscalls\([^}]+}\n','',prior.DOUBLES);assert count==1
        src=out/'doubles.c';src.write_text(doubles);obj=out/'doubles.o';shared=out/'caller.so'
        commands=[[report['tools']['cc']['path'],'-O2','-fPIC','-fno-stack-protector','-c',str(src),'-o',str(obj)],
            [report['tools']['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),built['native']['path'],owner['native']['path'],str(obj)]]
        for i,argv in enumerate(commands):
            done=subprocess.run(argv,capture_output=True,timeout=60)
            for stream in ('stdout','stderr'):(out/f'command-{i}.{stream}').write_bytes(getattr(done,stream))
            report['commands'].append(dict(argv=argv,returncode=done.returncode,stdout=identity(out/f'command-{i}.stdout'),stderr=identity(out/f'command-{i}.stderr')))
            assert done.returncode==0,done.stderr
        report['linked_binding']=contract.linked_binding(Path(built['native']['path']).read_bytes(),shared,imports=native.IMPORTS,exports=native.EXPORTS)
        library=C.CDLL(str(shared));fn=library.native_disk_init_usercopy_frame;fn.argtypes,fn.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
        library.install_observer.argtypes=[prior.CALLBACK];library.install_observer.restype=None
        parsed=contract.elf(shared.read_bytes());load=C.cast(fn,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value'];section=parsed['sections']['.text']
        assert C.string_at(load+section['address'],section['size'])==section['data'];rows=[]
        with gzip.open(out/'calls.jsonl.gz','wt') as trace:
            for case in cases():
                row=run_case(case,fn,library);rows.append(row);trace.write(json.dumps(row,sort_keys=True)+'\n')
        assert C.string_at(load+section['address'],section['size'])==section['data']
        native.verify(json.loads(a.native_report.read_bytes()));providers._verify_fionread(json.loads(a.owner_report.read_bytes()))
        for field,path in (('native_report',a.native_report),('owner_report',a.owner_report)):assert identity(path)==report[field]
        for row in report['tools'].values():assert identity(row['path'])==row
        for name,row in report['source_inputs'].items():assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_caller_calls=len(rows),native_owner_entries=sum(r['native_owner_entered'] for r in rows),
            instrumented_import_calls=sum(len(r['calls']) for r in rows),complete_root_bytes_compared=sum(r['complete_root_bytes_compared'] for r in rows),
            whole_user_outputs_unchanged_on_efault=True,trace=identity(out/'calls.jsonl.gz'),library=identity(shared),
            retained_owner_unsupported_errno=-95,outer_unknown_command_errno=-25,
            unsupported_owner_sentinels=sum(r['owner_result']==-95 for r in rows),
            full_width_enotty_returns=sum(r['actual_return_u64']==((-25)&M) for r in rows),
            unsupported_owner_refusals_skip_transport_and_preserve_user_bytes=True,
            complete_loaded_text_unchanged=True,all_source_tool_report_identities_reread=True)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_caller_calls','native_owner_entries','complete_root_bytes_compared')}))

if __name__=='__main__':main()
