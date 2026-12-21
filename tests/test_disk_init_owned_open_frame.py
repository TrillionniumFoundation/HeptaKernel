#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native owned-path caller plus original native open owners on ordinary arrays.

The physical-copy imports are bounded doubles. Real physical transfer and real
syscall return remain separate guest qualification.
"""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned open checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_usercopy_frame as prior
import test_x86_vfs_path_stat as graph
import disk_init_runtime_open_profile as oracle
import disk_init_usercopy_frame_build_support as native
import disk_init_usercopy_providers_build_support as providers
import userviews_contract as contract
M=(1<<64)-1
words,sha,identity=prior.words,native.sha,native.identity


def cases():
    values=[(b'alpha\0',64,2),(b'beta\0',5,0),(b'/alpha\0',64,2|512|524288),
            (b'alpha',5,3),(b'x'*64,64,3),(b'',0,3),(b'\0',1,3),
            (b'missing\0',64,2),(b'alpha\0',64,3),(b'alpha\0',64,64),
            (b'alpha/\0',64,2),(b'//beta\0',64,2),(b'beta\0',64,2|1024)]
    for nr in (2,257):
        for address in (0x40006010,0x40007ffb,0x40200ffd):
            for data,prefix,flags in values:
                for mask in (0,5,255):
                    yield dict(nr=nr,path=address,data=data.hex(),prefix=prefix,flags=flags|0xa5c31f4800000000,mask=mask,fd=-100)
        for fd,data in ((7,b'alpha\0'),(7,b'/alpha\0'),(-1,b'beta\0')):
            yield dict(nr=nr,path=0x40200010,data=data.hex(),prefix=64,flags=2,mask=0,fd=fd)
        for error in (-14,-5,-22):
            for mask in (0,255):
                yield dict(nr=nr,path=0x40006010,data='616c70686100',prefix=64,flags=3,mask=mask,fd=-100,input_plan_error=error)
        for prefix,transferred in ((65,65),(64,63),(6,7),(6,-14)):
            yield dict(nr=nr,path=0x40006010,data='616c70686100',prefix=prefix,flags=2,mask=0,fd=-100,transferred=transferred)
        for fault in ('fd-generation','ofd-generation','pin-write','bad-graph','bad-namespace'):
            yield dict(nr=nr,path=0x40200010,data='616c70686100',prefix=64,flags=2,mask=0,fd=-100,fault=fault)


def run_case(case,function,library):
    nr,source,prefix=(case[n] for n in ('nr','path','prefix'))
    registers=dict(zip(prior.RAW,struct.unpack('<20Q',prior.frame(nr,source)),strict=True))
    if nr==257:registers.update(rdi=case['fd']&M,rsi=source,rdx=case['flags'],r10=0x1122334455667788)
    else:registers.update(rdi=source,rsi=case['flags'],rdx=0x1122334455667788)
    registers['rax']|=0x1234567800000000
    raw=words(*(registers[name] for name in prior.RAW));saved=words(*(registers[name] for name in prior.SAVED))
    user=bytes((29*i+71)&255 for i in range(4096))
    context=bytearray((43*i+37)&255 for i in range(prior.CONTEXT_BYTES))
    context[prior.PROCESS:prior.PROCESS+32]=bytes(32)
    catalog=graph.catalog();model=graph.occupied(case['mask'],False);fault=case.get('fault')
    if fault=='fd-generation':model.fds[0][0]=M
    if fault=='ofd-generation':model.ofds[0][0]=M
    state=graph.state_of(model,active=1 if fault=='pin-write' else 0)
    if fault=='bad-graph':state=state[:24]+words(1)+state[32:]
    if fault=='bad-namespace':catalog=bytes(96)
    context[prior.NAMESPACE:prior.NAMESPACE+96]=catalog;context[prior.STATE:prior.STATE+9024]=state
    before=[raw,user,bytes(context)];after=[bytearray(data) for data in before]
    packet=saved+catalog;stage=bytearray(user)
    after[2][prior.SAVED_AT:prior.SAVED_AT+128]=saved
    after[2][prior.REQUEST:prior.REQUEST+136]=saved+bytes(8)
    after[2][prior.PACKET:prior.PACKET+224]=packet
    request=words(int.from_bytes(b'HKUCQ001','little'),1,0,source,64,0,0,0)
    plan=bytearray((13*i+19)&255 for i in range(192));plan[40:48]=words(prefix)
    after[2][oracle.PATH_REQUEST:oracle.PATH_REQUEST+64]=request
    data=bytes.fromhex(case['data']).ljust(max(prefix,64),b'y')
    plan_error=case.get('input_plan_error',0);transferred=case.get('transferred',prefix)
    order=[12,4];entered=False;selected=source;result=-5
    if not plan_error:
        after[2][oracle.PATH_PLAN:oracle.PATH_PLAN+192]=plan
        if prefix<=64:
            order.append(5);stage[:prefix]=data[:prefix]
            if transferred==prefix:
                if prefix==64 or b'\0' in data[:prefix]:selected=0x600000
                entered=True
    elif plan_error==-14:entered=True
    if entered:
        normalized=bytearray(packet);struct.pack_into('<Q',normalized,0,nr)
        struct.pack_into('<Q',normalized,24 if nr==2 else 32,selected)
        predicted=oracle.expected_open(normalized,stage,state)
        result=predicted['signed_status'];assert predicted['after'][:2]==(bytes(normalized),bytes(stage))
        after[2][prior.STATE:prior.STATE+9024]=predicted['after'][2]
    after[2][prior.STAGE:prior.STAGE+4096]=stage
    after[2][prior.ADAPTER:prior.ADAPTER+16]=words(1,result);after[0][112:120]=words(result)
    roots=[prior.Guarded(data,guard) for data,guard in zip(before,(0x91,0x37,0xd5),strict=True)]
    fp,up,cp=[root.pointer for root in roots];observed=[];errors=[]
    @prior.CALLBACK
    def callback(identifier,*args):
        try:
            args=[v or 0 for v in args];observed.append(identifier)
            if identifier==12:
                assert args==[cp+prior.SAVED_AT,128,cp+prior.NAMESPACE,96,cp+prior.PACKET,224]
                assert C.string_at(args[0],128)==saved
                C.memmove(args[4],packet,224);return 0
            if identifier==4:
                assert args==[cp+oracle.PATH_REQUEST,64,cp,65600,cp+oracle.PATH_PLAN,192]
                assert C.string_at(args[0],64)==request
                if not plan_error:C.memmove(args[4],bytes(plan),192)
                return plan_error&M
            if identifier==5:
                assert args==[cp+oracle.PATH_PLAN,192,cp,65600,cp+prior.STAGE,4096]
                C.memmove(args[4],data[:prefix],prefix);return transferred&M
            raise AssertionError(('unexpected import',identifier))
        except BaseException as error:errors.append(repr(error));return (-5)&M
    library.install_observer(callback)
    status=int(function(fp,160,up,4096,cp,prior.CONTEXT_BYTES))
    assert not errors,(case,errors)
    assert status==0 and observed==order,(case,status,observed,order)
    actual=[root.read() for root in roots]
    for i,(got,wanted) in enumerate(zip(actual,map(bytes,after),strict=True)):
        assert got==wanted,(case,'whole-root',i,next((j for j,(a,b) in enumerate(zip(got,wanted)) if a!=b),None),result)
    return dict(case=case,status='PASS',result=result,calls=order,native_open_owner_entered=entered,
        complete_root_bytes_compared=sum(map(len,actual)),before_sha256=list(map(sha,before)),after_sha256=list(map(sha,actual)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('native-report','providers-report','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();built=native.verify(json.loads(args.native_report.read_bytes()))
    owners=providers.verify(json.loads(args.providers_report.read_bytes()))
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-open-caller.v1',status='FAIL',runtime_qualified=False,
        actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD',native_report=identity(args.native_report),
        providers_report=identity(args.providers_report),original_open_owner_objects=None if oracle.selected() else owners['opening']['objects'],
        selected_open_owner_objects=owners['opening']['objects'],open_model_selection=oracle.binding())
    source_paths={Path(module.__file__).resolve() for module in tuple(sys.modules.values())
        if getattr(module,'__file__',None) and Path(module.__file__).resolve().is_relative_to(ROOT) and Path(module.__file__).is_file()}
    report['source_inputs']={str(p.relative_to(ROOT)):identity(p) for p in sorted(source_paths)}
    try:
        for name,row in report['source_inputs'].items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld')}
        report['tools']['python']=identity(Path(sys.executable).resolve())
        report['commands']=[]
        doubles=prior.DOUBLES
        for name in ('vfs_open_syscalls','native_vfs_legacy_open'):
            doubles,count=re.subn(r'uint32_t '+name+r'\([^}]+}\n','',doubles);assert count==1
        src=out/'doubles.c';src.write_text(doubles);obj=out/'doubles.o';shared=out/'caller.so'
        objects=[row['path'] for row in owners['opening']['objects'].values()]
        commands=[[report['tools']['cc']['path'],'-O2','-fPIC','-fno-stack-protector','-c',str(src),'-o',str(obj)],
            [report['tools']['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),built['native']['path'],*objects,str(obj)]]
        for index,argv in enumerate(commands):
            completed=subprocess.run(argv,capture_output=True,timeout=60)
            (out/f'command-{index}.stderr').write_bytes(completed.stderr)
            report['commands'].append(dict(argv=argv,returncode=completed.returncode,stdout_sha256=sha(completed.stdout),stderr_sha256=sha(completed.stderr)))
            assert completed.returncode==0,completed.stderr
        report['linked_binding']=contract.linked_binding(Path(built['native']['path']).read_bytes(),shared,imports=native.IMPORTS,exports=native.EXPORTS)
        library=C.CDLL(str(shared));fn=library.native_disk_init_usercopy_frame
        fn.argtypes,fn.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
        library.install_observer.argtypes=[prior.CALLBACK];library.install_observer.restype=None
        parsed=contract.elf(shared.read_bytes());load=C.cast(fn,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value'];section=parsed['sections']['.text']
        assert C.string_at(load+section['address'],section['size'])==section['data']
        rows=[]
        with gzip.open(out/'calls.jsonl.gz','wt') as trace:
            for case in cases():
                row=run_case(case,fn,library);rows.append(row);trace.write(json.dumps(row,sort_keys=True)+'\n')
        assert C.string_at(load+section['address'],section['size'])==section['data']
        native.verify(json.loads(args.native_report.read_bytes()));providers.verify(json.loads(args.providers_report.read_bytes()))
        assert identity(args.native_report)==report['native_report']
        assert identity(args.providers_report)==report['providers_report']
        for row in report['tools'].values():assert identity(row['path'])==row
        for name,row in report['source_inputs'].items():
            assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_caller_calls=len(rows),native_open_owner_entries=sum(r['native_open_owner_entered'] for r in rows),
            instrumented_import_calls=sum(len(r['calls']) for r in rows),complete_root_bytes_compared=sum(r['complete_root_bytes_compared'] for r in rows),
            complete_loaded_text_unchanged=True,trace=identity(out/'calls.jsonl.gz'),
            all_source_inputs_reread=True,all_tools_and_report_identities_reread=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),all_source_inputs_reread=False,all_tools_and_report_identities_reread=False);raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_caller_calls','native_open_owner_entries','complete_root_bytes_compared')}))

if __name__=='__main__':main()
