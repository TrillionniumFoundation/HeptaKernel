#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute only ordinary allocated-buffer policy bootstrap and live capture."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
import signal
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('native policy qualification requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_brk_policy_v1_reference as reference

EXPORTS={'boot':'native_disk_init_brk_policy_boot_v1','capture':'native_disk_init_brk_prepare_capture_v1'}
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def encoded(value):
    if isinstance(value,bytes):return dict(bytes_hex=value.hex())
    if isinstance(value,(list,tuple)):return [encoded(x) for x in value]
    if isinstance(value,dict):return {str(k):encoded(v) for k,v in value.items()}
    return value

def save(path,value,*,compress=False):
    raw=(json.dumps(encoded(value),sort_keys=True,separators=(',',':'))+'\n').encode()
    Path(path).write_bytes(gzip.compress(raw,compresslevel=6,mtime=0) if compress else raw)

class Buffer:
    def __init__(self,raw):
        self.size=len(raw);self.prefix=bytes([0xa7])*67;self.suffix=bytes([0x5d])*61
        self.raw=C.create_string_buffer(self.prefix+raw+self.suffix)
        self.pointer=C.addressof(self.raw)+len(self.prefix)
    def snapshot(self):
        return C.string_at(self.pointer,self.size)
    def checked(self):
        assert C.string_at(C.addressof(self.raw),len(self.prefix))==self.prefix
        assert C.string_at(self.pointer+self.size,len(self.suffix))==self.suffix
        return self.snapshot()
    def replace(self,raw):
        assert len(raw)==self.size
        C.memmove(self.pointer,raw,len(raw))

def load(kind,path):
    library=C.CDLL(str(path));function=getattr(library,EXPORTS[kind])
    function.argtypes=[C.c_void_p,C.c_uint64]*(2 if kind=='boot' else 1)
    function.restype=C.c_uint64
    return library,function

def observe(function,buffers,lengths):
    args=[]
    for buffer,length in zip(buffers,lengths,strict=True):args.extend((buffer.pointer,length))
    status=int(function(*args))
    return status,tuple(buffer.checked() for buffer in buffers)

def check(kind,function,case,buffers=None):
    before=case['before'];lengths=case['lengths']
    if buffers is None:buffers=tuple(Buffer(raw) for raw in before)
    assert tuple(b.snapshot() for b in buffers)==before
    actual=observe(function,buffers,lengths)
    wanted=reference.expected(kind,before,lengths)
    assert actual==wanted,(kind,case['id'],actual[0],wanted[0],
        tuple(sha(raw) for raw in actual[1]),tuple(sha(raw) for raw in wanted[1]))
    return dict(id=case['id'],before=before,lengths=lengths,status=actual[0],after=actual[1])

def retained(boot_function,capture_function):
    image=reference.accepted_image(filesz=23)
    image_buffer,policy_buffer=Buffer(image),Buffer(bytes(128))
    boot_rows=[]
    for index in range(3):
        before=(image_buffer.snapshot(),policy_buffer.snapshot())
        boot_rows.append(check('boot',boot_function,
            dict(id=f'boot-lifetime-{index}',before=before,lengths=(len(image),128)),(image_buffer,policy_buffer)))
    policy=policy_buffer.snapshot()
    context=Buffer(reference.context_seed(filesz=23,policy=policy));rows=[]
    for index in range(7):
        raw=context.snapshot()
        if index in (1,2,4):
            raw=reference.put(raw,768,index+1)
            raw=reference.put(raw,784,reference.START_BRK+index*13)
            raw=reference.put(raw,400,reference.START_BRK+index*29)
        if index==3:raw=reference.put(raw,384,1)
        if index==4:raw=reference.put(raw,384,0)
        if index==5:raw=reference.put(raw,1280+120,1)
        if index==6:raw=reference.put(raw,1280+120,0)
        context.replace(raw)
        row=check('capture',capture_function,dict(id=f'capture-lifetime-{index}',before=(raw,),lengths=(40960,)),(context,))
        row['caller_changes_before_call']=dict(previous_result_retained=True,step=index)
        rows.append(row)
    assert image_buffer.checked()==image and policy_buffer.checked()==policy
    return dict(boot_calls=len(boot_rows),capture_calls=len(rows),boot_rows=boot_rows,capture_rows=rows,
        retained_allocations=True,policy_from_actual_boot_result=True,
        caller_simulated_state_changes=True,actual_brk_finish_called=False,physical_commit=False)

CHILD_DEADLINE_SECONDS=15

def child_deadline():
    signal.signal(signal.SIGALRM,signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM})
    signal.alarm(CHILD_DEADLINE_SECONDS)


def protected(kind,library_path):
    page=mmap.PAGESIZE;libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    inventory={r['id']:r for r in reference.cases(kind)}
    selected=({'boot':['boot-basic','dirty-0-1','already-initialized','header-byte-0','data-filesz-0','data-filesz-16384'],
        'capture':['capture-basic','phase-1','nr-9','policy-byte-0','start-brk-binding-mismatch',
                   f'live-epoch-{reference.MAX}',f'requested-{reference.MAX}']})[kind]
    rows=[]
    for placement in ('start','end'):
        for name in selected:
            case=inventory[name];wanted=reference.expected(kind,case['before'],case['lengths'])
            pid=os.fork()
            if pid==0:
                try:
                    child_deadline()
                    library,function=load(kind,library_path);blocks=[];pointers=[]
                    for index,raw in enumerate(case['before']):
                        inner=((len(raw)+page-1)//page)*page
                        block=mmap.mmap(-1,inner+2*page,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                        address=C.addressof(C.c_ubyte.from_buffer(block))
                        assert libc.mprotect(address,page,0)==0
                        assert libc.mprotect(address+page+inner,page,0)==0
                        pointer=address+page+(0 if placement=='start' else inner-len(raw))
                        C.memmove(pointer,raw,len(raw));blocks.append(block);pointers.append(pointer)
                        if (kind=='boot' and index==0) or wanted[0]!=0:
                            assert libc.mprotect(address+page,inner,mmap.PROT_READ)==0
                    args=[]
                    for pointer,length in zip(pointers,case['lengths'],strict=True):args.extend((pointer,length))
                    actual=(int(function(*args)),tuple(C.string_at(pointer,len(raw))
                        for pointer,raw in zip(pointers,case['before'],strict=True)))
                    assert actual==wanted
                    os._exit(0)
                except BaseException:
                    os._exit(101)
            _,wait_status=os.waitpid(pid,0)
            assert os.WIFEXITED(wait_status) and os.WEXITSTATUS(wait_status)==0,(kind,name,placement,wait_status)
            rows.append(dict(id=name,placement=placement,wait_status=wait_status,
                expected_status=wanted[0],lengths=case['lengths'],
                readonly_entire_roots_on_refusal=wanted[0]!=0,
                readonly_image=kind=='boot',guard_pages=True,deadline_seconds=CHILD_DEADLINE_SECONDS))
    raw_rows=[]
    for case in reference.cases(kind):
        lengths=case['lengths']
        wrong=(tuple(lengths)!=(40960,)) if kind=='capture' else not (176<=lengths[0]<=65536 and lengths[1]==128)
        if not wrong:continue
        pid=os.fork()
        if pid==0:
            try:
                child_deadline()
                library,function=load(kind,library_path)
                args=[]
                for length in lengths:args.extend((None,length))
                status=int(function(*args))
                os._exit(0 if status==reference.EINVAL else 102)
            except BaseException:
                os._exit(103)
        _,wait_status=os.waitpid(pid,0)
        assert os.WIFEXITED(wait_status) and os.WEXITSTATUS(wait_status)==0,(kind,case['id'],wait_status)
        raw_rows.append(dict(id=case['id'],lengths=lengths,wait_status=wait_status,
                             expected_status=reference.EINVAL,null_pointers=True,deadline_seconds=CHILD_DEADLINE_SECONDS))
    return dict(allocated_calls=len(rows),raw_shape_calls=len(raw_rows),allocated_rows=rows,raw_rows=raw_rows)

def negatives(build):
    rows=[]
    for kind,modules in build['modules'].items():
        for name,module in sorted(modules.items()):
            if name=='correct':continue
            library,function=load(kind,module['library']['path']);detected=None
            for count,case in enumerate(reference.cases(kind),1):
                actual=observe(function,tuple(Buffer(raw) for raw in case['before']),case['lengths'])
                wanted=reference.expected(kind,case['before'],case['lengths'])
                if actual!=wanted:
                    detected=dict(case=case['id'],before=case['before'],lengths=case['lengths'],
                                  observed=actual,expected=wanted)
                    break
            assert detected is not None,('undetected compiler-built control',kind,name)
            rows.append(dict(kind=kind,name=name,calls=count,detected=detected,library=module['library']))
    assert len(rows)==7
    return dict(modules=len(rows),calls=sum(r['calls'] for r in rows),rows=rows)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model',action='store_true')
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.model:
        import author_disk_init_brk_policy_v1 as author
        bound=author.generated(ROOT)
        assert all((ROOT/path).read_bytes()==raw for path,raw in bound.items())
        result=reference.check_model()
        result['source_inputs']={str(path):identity(ROOT/path) for path in bound}
        result['reference']=identity(reference.__file__)
        if args.output:
            args.output.parent.mkdir(parents=True,exist_ok=True)
            assert not args.output.exists()
            save(args.output,result)
        print(json.dumps(result));return
    if args.build_report is None or args.output is None:
        parser.error('native mode requires --build-report and --output')
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-brk-policy-native.v1',status='FAIL',
        native_boot_calls=None,native_capture_calls=None,incorrect_calls=None,guest_executions=0,
        native_counters_complete=False,
        physical_brk_campaigns=0,runtime_adopted=False,full_linux_acceptance='HOLD',artifacts={})
    try:
        import disk_init_brk_policy_v1_build_support as native
        build=json.loads(args.build_report.read_bytes());native.verify(build)
        report['build_report']=identity(args.build_report)
        report['test_driver']=identity(__file__);report['reference']=identity(reference.__file__)
        report['model']=reference.check_model()
        libraries={};functions={};literal={}
        for kind in ('boot','capture'):
            path=build['modules'][kind]['correct']['library']['path']
            libraries[kind],functions[kind]=load(kind,path)
            cases=reference.cases(kind)
            literal[kind]=dict(calls=len(cases),rows=[check(kind,functions[kind],case) for case in cases])
            artifact=output/(kind+'-literal.json.gz')
            save(artifact,literal[kind],compress=True)
            report['artifacts'][kind+'_literal']=dict(evidence=identity(artifact),calls=literal[kind]['calls'])
        retained_rows=retained(functions['boot'],functions['capture'])
        artifact=output/'retained.json.gz';save(artifact,retained_rows,compress=True)
        report['artifacts']['retained']=dict(evidence=identity(artifact),
            boot_calls=retained_rows['boot_calls'],capture_calls=retained_rows['capture_calls'])
        guards={}
        for kind in ('boot','capture'):
            guards[kind]=protected(kind,build['modules'][kind]['correct']['library']['path'])
            artifact=output/(kind+'-protected.json');save(artifact,guards[kind])
            report['artifacts'][kind+'_protected']=dict(evidence=identity(artifact),
                allocated_calls=guards[kind]['allocated_calls'],raw_shape_calls=guards[kind]['raw_shape_calls'])
        wrong=negatives(build);artifact=output/'negative-controls.json.gz';save(artifact,wrong,compress=True)
        report['artifacts']['negative_controls']=dict(evidence=identity(artifact),calls=wrong['calls'],modules=wrong['modules'])
        for kind in ('boot','capture'):
            report['native_'+kind+'_calls']=(literal[kind]['calls']+retained_rows[kind+'_calls']+
                guards[kind]['allocated_calls']+guards[kind]['raw_shape_calls'])
        report['incorrect_calls']=wrong['calls']
        report['native_counters_complete']=True
        native.verify(build)
        assert identity(args.build_report)==report['build_report']
        assert identity(__file__)==report['test_driver'] and identity(reference.__file__)==report['reference']
        report['status']='PASS'
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        save(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_boot_calls','native_capture_calls','incorrect_calls')}))

if __name__=='__main__':
    main()
