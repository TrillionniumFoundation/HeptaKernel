#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual HIA pathname caller with ordinary instrumented import doubles.
Physical copying and actual metadata owners require separate guest tests.
"""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Pathname checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_usercopy_frame as prior
import test_x86_vfs_newfstatat as oracle
import disk_init_usercopy_frame_build_support as native
import userviews_contract as contract
M=(1<<64)-1
PATH_REQUEST,PATH_PLAN=79704,79768
words,sha,identity=prior.words,native.sha,native.identity

def cases():
    for nr in (4,6,262):
        for data,prefix in ((b'alpha\0',64),(b'beta\0',5),(b'alpha',5),(b'x'*64,64),(b'',0)):
            for output in (0x40006040,0x600140,0x600f70,0x600f71):
                yield dict(nr=nr,data=data.hex(),prefix=prefix,output=output,path=0x40200ffd,flags=0,fd=-100)
        for flags,fd,data in ((M,0,b'\0'),(M,7,b'\0'),(0,0,b'\0'),(0x1000,-100,b'\0'),
                              (1,-100,b'alpha\0'),(0,0,b'alpha\0'),(0,-1,b'/alpha\0')):
            yield dict(nr=nr,data=data.hex(),prefix=64,output=0x40006040,path=0x40007ffc,flags=flags,fd=fd)
        for error in (-14,-5,-22):
            yield dict(nr=nr,data='616c70686100',prefix=64,output=0x40006040,path=0x40200010,
                flags=1 if nr==262 else 0,fd=-100,input_plan_error=error)
        for prefix,transferred in ((65,65),(64,63),(6,7),(6,-14)):
            yield dict(nr=nr,data='616c70686100',prefix=prefix,output=0x40006040,path=0x40006010,
                flags=0,fd=-100,transferred=transferred)

def run_case(case,function,library):
    nr,source,output,prefix=(case[n] for n in ('nr','path','output','prefix'))
    registers=dict(zip(prior.RAW,struct.unpack('<20Q',prior.frame(nr,output)),strict=True))
    if nr==262:registers.update(rdi=case['fd']&M,rsi=source,rdx=output,r10=case['flags']&M)
    else:registers.update(rdi=source,rsi=output)
    registers['rax']|=0x1234567800000000
    raw=words(*(registers[name] for name in prior.RAW));saved=words(*(registers[name] for name in prior.SAVED))
    user=bytes((29*i+71)&255 for i in range(4096))
    context=bytearray((43*i+37)&255 for i in range(prior.CONTEXT_BYTES))
    context[prior.PROCESS:prior.PROCESS+32]=bytes(32)
    context[prior.NAMESPACE:prior.NAMESPACE+96]=oracle.catalog()
    context[prior.STATE:prior.STATE+9024]=oracle.state_of(oracle.layout())
    before=[raw,user,bytes(context)];after=[bytearray(data) for data in before]
    q=saved+bytes(context[prior.NAMESPACE:prior.NAMESPACE+96]);stage=bytearray(user)
    after[2][prior.SAVED_AT:prior.SAVED_AT+128]=saved
    after[2][prior.REQUEST:prior.REQUEST+136]=saved+bytes(8)
    after[2][prior.PACKET:prior.PACKET+224]=q
    path_request=words(int.from_bytes(b'HKUCQ001','little'),1,0,source,64,0,0,0)
    path_plan=bytearray((13*i+19)&255 for i in range(192));path_plan[40:48]=words(prefix)
    after[2][PATH_REQUEST:PATH_REQUEST+64]=path_request
    data=bytes.fromhex(case['data']).ljust(max(prefix,64),b'y')
    plan_error=case.get('input_plan_error',0);transfer=case.get('transferred',prefix)
    order=[12,4];metadata=False;output_plan=False;input_transfer=False
    normalized=bytearray(q);selected=source
    if not plan_error:
        after[2][PATH_PLAN:PATH_PLAN+192]=path_plan
        if prefix<=64:
            order.append(5);input_transfer=True;stage[:prefix]=data[:prefix]
            if transfer==prefix:
                if prefix==64 or b'\0' in data[:prefix]:selected=0x600000
                metadata=True
            else:result=-5
        else:result=-5
    elif plan_error==-14:metadata=True
    else:result=-5
    metadata_stage=bytes(stage)
    if metadata:
        order.append(13)
        values={0:registers['rax'] if nr==262 else 262,24:registers['rdi'] if nr==262 else (-100)&M,
            32:selected,40:0x600000,64:registers['r10'] if nr==262 else (0x100 if nr==6 else 0)}
        for offset,value in values.items():struct.pack_into('<Q',normalized,offset,value)
        predicted=oracle.expected(bytes(normalized),bytes(stage),bytes(context[prior.STATE:prior.STATE+9024]))
        result=predicted['signed_status'];stage=bytearray(predicted['after'][1])
        if result==0:
            if 0x600000<=output<0x601000:
                if output+144>0x601000:result=-14
                else:after[1][output-0x600000:output-0x600000+144]=stage[:144]
            else:
                output_plan=True;order += [4,5]
                out_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,output,144,0,0,0)
                out_plan=bytearray((11*i+31)&255 for i in range(192));out_plan[40:48]=words(144)
                after[2][prior.PLAN_REQUEST:prior.PLAN_REQUEST+64]=out_request
                after[2][prior.PLAN:prior.PLAN+192]=out_plan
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
                C.memmove(args[4],q,224);return 0
            if identifier==4:
                if args[0]==cp+PATH_REQUEST:
                    assert args==[cp+PATH_REQUEST,64,cp,65600,cp+PATH_PLAN,192]
                    assert C.string_at(args[0],64)==path_request
                    if not plan_error:C.memmove(args[4],bytes(path_plan),192)
                    return plan_error&M
                assert output_plan and args==[cp+prior.PLAN_REQUEST,64,cp,65600,cp+prior.PLAN,192]
                assert C.string_at(args[0],64)==out_request
                C.memmove(args[4],bytes(out_plan),192);return 0
            if identifier==5:
                assert args[2:]==[cp,65600,cp+prior.STAGE,4096]
                if args[0]==cp+PATH_PLAN:
                    assert input_transfer and args[1]==192
                    C.memmove(args[4],data[:prefix],prefix);return transfer&M
                assert output_plan and args[:2]==[cp+prior.PLAN,192]
                assert C.string_at(args[4],144)==bytes(stage[:144]);return 144
            if identifier==13:
                assert metadata and args==[cp+prior.PACKET,224,cp+prior.STAGE,4096,cp+prior.STATE,9024]
                assert C.string_at(args[0],224)==bytes(normalized)
                assert C.string_at(args[2],4096)==metadata_stage
                assert C.string_at(args[4],9024)==before[2][prior.STATE:prior.STATE+9024]
                C.memmove(args[2],predicted['after'][1],4096);return predicted['status']
            raise AssertionError(('unexpected import',identifier))
        except BaseException as error:errors.append(repr(error));return (-5)&M
    library.install_observer(callback)
    status=int(function(fp,160,up,4096,cp,prior.CONTEXT_BYTES))
    assert not errors,(case,errors)
    assert status==0 and observed==order,(case,status,observed,order)
    actual=[root.read() for root in roots]
    assert actual==list(map(bytes,after)),(case,'complete raw/user/context mismatch')
    return dict(case=case,status='PASS',result=result,calls=order,
        complete_root_bytes_compared=sum(map(len,actual)),before_sha256=list(map(sha,before)),after_sha256=list(map(sha,actual)))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();built=native.verify(json.loads(args.native_report.read_bytes()))
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-path-caller.v1',status='FAIL',runtime_qualified=False,
        actual_privileged_calls=0,real_vfs_provider_calls=0,full_linux_acceptance='HOLD',native_report=identity(args.native_report))
    try:
        paths=set(native.source_paths())|{Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}
        for name,row in report['source_inputs'].items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        src=out/'doubles.c';src.write_text(prior.DOUBLES);obj=out/'doubles.o';shared=out/'caller.so'
        commands=[['cc','-O2','-fPIC','-fno-stack-protector','-c',str(src),'-o',str(obj)],
            ['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),built['native']['path'],str(obj)]]
        for index,argv in enumerate(commands):
            completed=subprocess.run(argv,capture_output=True,timeout=60)
            (out/f'command-{index}.stderr').write_bytes(completed.stderr);assert completed.returncode==0,completed.stderr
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
        native.verify(json.loads(args.native_report.read_bytes()))
        assert identity(args.native_report)==report['native_report']
        for name,row in report['source_inputs'].items():
            assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_caller_calls=len(rows),instrumented_import_calls=sum(len(row['calls']) for row in rows),
            complete_root_bytes_compared=sum(row['complete_root_bytes_compared'] for row in rows),
            complete_loaded_text_unchanged=True,trace=identity(out/'calls.jsonl.gz'),all_sources_and_native_object_reread=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_caller_calls','instrumented_import_calls','complete_root_bytes_compared')}))

if __name__=='__main__':main()
