#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real descriptor coordinator, original owner, and guarded imports."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import secrets
import shutil
import signal
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor-start qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_descriptor_start_build_support as native
import disk_init_descriptor_support as oracle
from hia_object_snapshot import sealed_objects,verify_originals
MASK=(1<<64)-1
SIZES=(2128,4216,72)
COUNTS=(0,1,(1<<32)-1,1<<63,MASK-1,MASK)
DOUBLE_C=ROOT/'tests/fixtures/disk_init_descriptor_start_double.c'
DOUBLE_S=ROOT/'tests/fixtures/disk_init_descriptor_start_double.S'
sha,identity=native.sha,native.identity

def word(raw,at):
    return struct.unpack_from('<Q',raw,at)[0]

def put(raw,at,value):
    struct.pack_into('<Q',raw,at,value&MASK)

class Root:
    def __init__(self,raw):
        self.owner=C.create_string_buffer(self.guarded(raw),len(raw)+64)
        self.pointer=C.addressof(self.owner)+32
    @staticmethod
    def guarded(raw):
        return b'\x69'*32+bytes(raw)+b'\xb7'*32
    def read(self):
        raw=self.owner.raw
        assert raw[:32]==b'\x69'*32 and raw[-32:]==b'\xb7'*32
        return raw[32:-32]
    def replace(self,raw):
        assert len(raw)+64==len(self.owner)
        C.memmove(self.pointer,raw,len(raw))

def provider_status(request,tables,gdt):
    """Independent ABI admission model; output bytes use the architectural oracle."""
    assert (len(request),len(tables),len(gdt))==(2128,4200,72)
    fields=struct.unpack('<266Q',request)
    version,start,end,gdt_address,idt,tss,fault,fault_top,irq,irq_top=fields[:10]
    extents=((gdt_address,72,16),(idt,4200,4096),(fault,16384,16),(irq,262144,16))
    if not (version==2 and start==0x100000 and start<end<=0x5df000 and end%4096==0):
        return 2
    if not all(base>=start and base%alignment==0 and base+size<=end and
               base+size<=MASK for base,size,alignment in extents):
        return 2
    if not (tss==idt+4096 and fault_top==fault+16384 and irq_top==irq+262144):
        return 2
    regions=sorted((base,base+size) for base,size,_ in extents)
    if not all(a[1]<=b[0] for a,b in zip(regions,regions[1:])):
        return 2
    if not all(start<=address<end for address in fields[10:]):
        return 4
    if tables!=bytes(4200):
        return 3
    gdt_words=list(struct.unpack('<9Q',gdt))
    for index in (1,2,3):
        gdt_words[index]&=~(1<<40)
    return 0 if tuple(gdt_words)==oracle.BOOT_GDT else 3

def prediction(before,lengths,config=None,addresses=None):
    request,aggregate,gdt=bytes(before[0]),bytearray(before[1]),bytearray(before[2])
    assert tuple(map(len,before))==SIZES
    if tuple(lengths)!=SIZES:
        return MASK-21,list(map(bytes,before)),[0]*18 if config is not None else None
    old_status=word(aggregate,4208)
    put(aggregate,4200,word(aggregate,4200)+1)
    observed=None
    if config is None:
        status=provider_status(request,bytes(aggregate[:4200]),bytes(gdt))
        if status==0:
            same_request,tables,gdt_after=oracle.expected_roots(request,bytes(gdt))
            assert same_request==request
            aggregate[:4200]=tables
            gdt[:]=gdt_after
    else:
        status,payload=config
        assert 0<=status<1<<32 and addresses is not None and len(addresses)==3
        observed=[1,0,word(aggregate,4200),old_status,2128,4200,72,
                  word(request,0),word(request,2120),word(aggregate,0),word(aggregate,4192),
                  word(gdt,0),word(gdt,64),*addresses,status,payload]
        put(aggregate,0,payload)
        put(aggregate,4192,MASK^status)
        put(gdt,64,payload^0xa5a55a5af00f0ff0)
    put(aggregate,4208,status)
    return status,[request,bytes(aggregate),bytes(gdt)],observed

def load_function(path):
    path=Path(path)
    library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3
    function.restype=C.c_uint64
    parsed=native.elf(path.read_bytes())
    section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread

def configure_double(library):
    library.configure.argtypes=[C.c_void_p]*3+[C.c_uint32,C.c_uint64]
    library.configure.restype=None
    library.observations.argtypes=[]
    library.observations.restype=C.c_void_p

def observed_words(library):
    return list(struct.unpack('<18Q',C.string_at(library.observations(),144)))

def source_paths():
    paths={Path(__file__).resolve(),DOUBLE_C,DOUBLE_S,Path(oracle.__file__).resolve(),
           *native.own_source_paths()}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)

def shape_rows():
    result=[]
    for root,required in enumerate(SIZES):
        for size in (0,1,required-1,required+1,MASK):
            lengths=list(SIZES);lengths[root]=size
            result.append((f'{root}-{size}',tuple(lengths)))
    result.append(('all',(0,0,0)))
    return result

def verify_saved(path):
    counts=dict(cases=0,real=0,controlled=0,original_provider_calls=0,
                controlled_import_calls=0,repeated_root_calls=0)
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for line in stream:
            row=json.loads(line)
            before_guarded=[bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==3
            before=[raw[32:-32] for raw in before_guarded]
            assert tuple(map(len,before))==SIZES
            assert all(raw==Root.guarded(raw[32:-32]) for raw in before_guarded+after_guarded)
            result,expected,observed=prediction(before,row['lengths'],row['configuration'],row['addresses'])
            assert row['actual']==result and after_guarded==[Root.guarded(raw) for raw in expected]
            assert row['observations']==observed
            ranges=row['allocation_ranges']
            assert len(ranges)==3 and all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            reached=int(tuple(row['lengths'])==SIZES)
            assert row['provider_calls_expected']==reached
            counts['cases']+=1
            counts['real' if row['configuration'] is None else 'controlled']+=1
            counts['original_provider_calls' if row['configuration'] is None else 'controlled_import_calls']+=reached
            counts['repeated_root_calls']+=int(row['repeated_root'])
    return dict(counts,complete_guarded_roots_replayed=True,native_calls_added=0)

def protected_calls(function,controlled,double):
    """Fork isolates true guard pages and read-only request mappings."""
    reader,writer=os.pipe()
    child=os.fork()
    if child==0:
        os.close(reader)
        signal.alarm(60)
        result=dict(status='FAIL',shape_cases=[],guarded_cases=[])
        code=2
        try:
            libc=C.CDLL(None,use_errno=True)
            libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
            libc.mmap.restype=C.c_void_p
            libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
            libc.mprotect.restype=C.c_int
            libc.munmap.argtypes=[C.c_void_p,C.c_size_t]
            libc.munmap.restype=C.c_int
            page=mmap.PAGESIZE
            inaccessible=[int(libc.mmap(None,2*page,0,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,-1,0)) for _ in range(3)]
            assert all(address not in (0,MASK) for address in inaccessible)
            assert len(set(inaccessible))==3
            for label,lengths in shape_rows():
                for kind,chosen in (('original',function),('controlled',controlled)):
                    if kind=='controlled':
                        double.configure(*inaccessible,0,0xabcdef0123456789)
                    actual=int(chosen(*(value for address,size in zip(inaccessible,lengths,strict=True)
                                        for value in (address,size))))
                    assert actual==MASK-21
                    if kind=='controlled':
                        assert observed_words(double)==[0]*18
                    result['shape_cases'].append(dict(name=label,kind=kind,lengths=list(lengths),actual=actual))
            for address in inaccessible:
                assert libc.munmap(address,2*page)==0
            for right in (False,True):
                for kind in ('accepted','last-target','last-table','last-gdt'):
                    request=bytearray(oracle.request(gdt=0x400000,idt=0x425000,
                        stack=0x43d000,irq_stack=0x481000))
                    aggregate=bytearray(4216)
                    gdt=bytearray(oracle.bootstrap_gdt(7))
                    put(aggregate,4200,MASK)
                    put(aggregate,4208,0xfedcba9876543210)
                    if kind=='last-target':
                        put(request,2120,0x5df000)
                    elif kind=='last-table':
                        aggregate[4199]=1
                    elif kind=='last-gdt':
                        gdt[-1]^=0x80
                    before=list(map(bytes,(request,aggregate,gdt)))
                    expected_status,expected,_=prediction(before,SIZES)
                    mappings=[];pointers=[];records=[]
                    for index,raw in enumerate(before):
                        capacity=((len(raw)+page-1)//page)*page
                        allocation=mmap.mmap(-1,capacity+2*page,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                        base=C.addressof(C.c_char.from_buffer(allocation))
                        assert libc.mprotect(base,page,0)==0
                        assert libc.mprotect(base+page+capacity,page,0)==0
                        offset=capacity-len(raw) if right else 0
                        initial=bytearray(b'\xc7'*capacity)
                        initial[offset:offset+len(raw)]=raw
                        C.memmove(base+page,bytes(initial),capacity)
                        if index==0:
                            assert libc.mprotect(base+page,capacity,mmap.PROT_READ)==0
                        mappings.append((allocation,base,capacity,offset))
                        pointers.append(base+page+offset)
                        records.append(dict(capacity=capacity,offset=offset,before_hex=bytes(initial).hex()))
                    actual=int(function(*(value for pointer,size in zip(pointers,SIZES,strict=True)
                                          for value in (pointer,size))))
                    assert actual==expected_status
                    for index,(allocation,base,capacity,offset) in enumerate(mappings):
                        actual_pages=C.string_at(base+page,capacity)
                        expected_pages=bytearray(bytes.fromhex(records[index]['before_hex']))
                        expected_pages[offset:offset+SIZES[index]]=expected[index]
                        assert actual_pages==expected_pages
                        records[index]['after_hex']=actual_pages.hex()
                        allocation.close()
                    if actual==0:
                        oracle.assert_descriptor_fields(expected[0],expected[1][:4200],expected[2])
                    result['guarded_cases'].append(dict(name=kind,right_boundary=right,actual=actual,roots=records))
            result.update(status='PASS',protected_coordinator_calls=len(result['shape_cases'])+len(result['guarded_cases']),
                shape_refusals=len(result['shape_cases']),readonly_request_calls=len(result['guarded_cases']),
                original_provider_calls=len(result['guarded_cases']),
                guard_pages_enforced=True,readonly_request_enforced=True)
            code=0
        except BaseException as error:
            result['error']=repr(error)
        packet=json.dumps(result,sort_keys=True).encode()
        while packet:
            written=os.write(writer,packet)
            packet=packet[written:]
        os.close(writer)
        os._exit(code)
    os.close(writer)
    raw=bytearray()
    while True:
        chunk=os.read(reader,65536)
        if not chunk:break
        raw.extend(chunk)
        assert len(raw)<4*1024*1024
    os.close(reader)
    _,status=os.waitpid(child,0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(status,raw[-2000:])
    result=json.loads(raw)
    assert result['status']=='PASS'
    assert result['shape_refusals']==2*len(shape_rows())
    assert result['readonly_request_calls']==8
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    args.native_report=args.native_report.resolve()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-descriptor-start-host.v1',status='FAIL',
        output=str(output),runtime_qualified=False,guest_executions=0,privileged_operations=0,
        host_physical_authority_claimed=False,full_linux_acceptance='HOLD',cases=[],compiled_controls=[])
    trace=None
    try:
        native_raw=args.native_report.read_bytes()
        native_identity=identity(args.native_report)
        assert native_identity['sha256']==sha(native_raw)
        built=native.verify(json.loads(native_raw))
        report['native_report']=native_identity
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes()
            assert sha(raw)==row['sha256']
            target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={}
        for name in ('cc','ld','nm'):
            path=shutil.which(name)
            assert path is not None,name
            tools[name]=identity(Path(path).resolve())
        tools['python']=identity(Path(sys.executable).resolve())
        report['tools']=tools
        commands=[]
        report['commands']=commands
        def command(argv,*,pass_fds=()):
            argv=list(map(str,argv))
            result=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=pass_fds)
            index=len(commands)
            stdout=output/f'command-{index}.stdout';stderr=output/f'command-{index}.stderr'
            stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
            commands.append(dict(argv=argv,returncode=result.returncode,
                                 stdout=identity(stdout),stderr=identity(stderr)))
            assert result.returncode==0 and not result.stderr,commands[-1]
            return result.stdout
        double_object=output/'provider-observer.o'
        double_wrapper=output/'provider-result-width.o'
        command([tools['cc']['path'],'-O2','-fPIC','-ffreestanding','-fno-builtin','-fno-stack-protector',
                 '-Wall','-Wextra','-Werror','-c',DOUBLE_C,'-o',double_object])
        command([tools['cc']['path'],'-m64','-c',DOUBLE_S,'-o',double_wrapper])
        double_ids=[identity(path) for path in (double_object,double_wrapper)]
        def link_control(caller,destination):
            paths=[Path(caller),double_object,double_wrapper]
            hashes=[sha(path.read_bytes()) for path in paths]
            with sealed_objects(paths,hashes) as sealed:
                command([tools['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack',
                         '-o',destination,*sealed['paths']],pass_fds=sealed['descriptors'])
                verify_originals(paths,sealed['payloads'])
            assert not command([tools['nm']['path'],'-u',destination])
            return identity(destination)
        controlled_path=output/'controlled-import.so'
        report['controlled_library']=link_control(built['caller']['path'],controlled_path)
        report['controlled_import_kind']='host-only C observer with valid u32 result and dirty upper32; no original-provider execution credit'
        library,function,reread=load_function(built['shared_library']['path'])
        double,controlled,reread_double=load_function(controlled_path)
        configure_double(double)
        seed=secrets.token_bytes(32)
        (output/'seed.bin').write_bytes(seed)
        report['seed']=identity(output/'seed.bin')
        def initial(label,*,request=None,tables=None,gdt=None,count=0,previous_status=MASK,randomized=False):
            if randomized:
                raws=[hashlib.shake_256(seed+label.encode()+bytes([index])).digest(size)
                      for index,size in enumerate(SIZES)]
                aggregate=bytearray(raws[1])
                request,gdt=raws[0],raws[2]
            else:
                request=oracle.request() if request is None else bytes(request)
                gdt=oracle.bootstrap_gdt() if gdt is None else bytes(gdt)
                aggregate=bytearray(4216)
                aggregate[:4200]=bytes(4200) if tables is None else bytes(tables)
            put(aggregate,4200,count)
            put(aggregate,4208,previous_status)
            result=[bytes(request),bytes(aggregate),bytes(gdt)]
            assert tuple(map(len,result))==SIZES
            return result
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',mtime=0)
        def journal(row):
            with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n')
        def execute(label,before,*,lengths=SIZES,config=None,chosen=None,observer=None,
                    expect_difference=False,roots=None):
            repeated=roots is not None
            roots=[Root(raw) for raw in before] if roots is None else roots
            assert [root.read() for root in roots]==list(map(bytes,before))
            addresses=[root.pointer for root in roots]
            ranges=sorted((C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)) for root in roots)
            assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            expected_status,expected,expected_observations=prediction(before,lengths,config,addresses)
            call=function if config is None else controlled
            observer=double if config is not None and observer is None else observer
            if chosen is not None:call=chosen
            if config is not None:observer.configure(*addresses,*config)
            attempt=dict(name=label,lengths=list(lengths),configuration=config,
                         expected_result=expected_status,compiled_control=expect_difference)
            before_guarded=[root.owner.raw for root in roots]
            journal(dict(attempt,stage='before_call'))
            result=int(call(*(value for root,size in zip(roots,lengths,strict=True) for value in (root.pointer,size))))
            after_guarded=[root.owner.raw for root in roots]
            actual=[root.read() for root in roots]
            observations=observed_words(observer) if config is not None else None
            journal(dict(attempt,stage='returned',actual=result,output_sha256=[sha(raw) for raw in after_guarded]))
            equal=result==expected_status and actual==expected and observations==expected_observations
            if expect_difference:
                assert not equal,(label,'compiled wrong coordinator escaped the oracle')
                return dict(name=label,detected=True,actual=result,expected=expected_status,
                    actual_root_sha256=[sha(raw) for raw in actual],expected_root_sha256=[sha(raw) for raw in expected],
                    observations=observations,expected_observations=expected_observations,guards_unchanged=True)
            assert equal,(label,result,expected_status,[i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b],
                          observations,expected_observations)
            assert actual[0]==before[0]
            if config is None and result==0:
                oracle.assert_descriptor_fields(actual[0],actual[1][:4200],actual[2])
            reached=int(tuple(lengths)==SIZES)
            row=dict(name=label,lengths=list(lengths),configuration=config,addresses=addresses,
                allocation_ranges=ranges,actual=result,observations=observations,provider_calls_expected=reached,
                repeated_root=repeated,before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row,sort_keys=True)+'\n').encode());trace.flush()
            report['cases'].append(dict(name=label,result=result,lengths=list(lengths),
                provider='original-HIA' if config is None else 'controlled-import',
                provider_calls_expected=reached,repeated_root=repeated,
                complete_root_bytes_compared=sum(SIZES),guard_bytes_compared=192))
            return actual
        layouts=((0x200000,0x210000,0x220000,0x280000),
                 (0x100000,0x101000,0x103000,0x120000),
                 (0x3fefb0,0x100000,0x102000,0x300000),
                 (0x108000,0x106000,0x102000,0x200000),
                 (0x200000,0x210000,0x220000,0x3bf000),
                 (0x200000,0x210000,0x220000,0x224000),
                 (0x100000,0x101000,0x220000,0x1e0000),
                 (0x180000,0x190000,0x1a0000,0x100000),
                 (0x400000,0x425000,0x43d000,0x481000),
                 (0x5defb0,0x510000,0x520000,0x540000))
        for ordinal,(gdt_address,idt,fault,irq) in enumerate(layouts):
            request=oracle.request(gdt_address,idt,fault,irq_stack=irq)
            for accessed in range(8):
                label=f'real-layout-{ordinal}-{accessed}'
                before=initial(label,request=request,gdt=oracle.bootstrap_gdt(accessed),
                    count=COUNTS[(ordinal+accessed)%len(COUNTS)],previous_status=0xfedcba9876543210)
                assert prediction(before,SIZES)[0]==0
                execute(label,before)
        query=oracle.request()
        invalid=((0,(0,1,3,MASK)),(1,(0,0x101000,MASK)),
                 (2,(0,0x100000,0x5df001,0x5e0000,MASK)),
                 (3,(0,0xffff0,0x200001,0x5df000,MASK-71,MASK)),
                 (4,(0,0xff000,0x210001,0x5de000,MASK-4095)),
                 (5,(0,0x210000,0x211001,MASK)),
                 (6,(0,0xffff0,0x220001,0x5db010,MASK-16383)),
                 (7,(0,0x220000,0x224001,MASK)),
                 (8,(0,0xffff0,0x280001,0x59f010,MASK-262143,MASK)),
                 (9,(0,0x280000,0x2c0001,MASK)))
        for field,values in invalid:
            for value in values:
                changed=bytearray(query);put(changed,field*8,value)
                label=f'real-header-{field}-{value}'
                before=initial(label,request=changed,count=COUNTS[field%len(COUNTS)])
                assert prediction(before,SIZES)[0]==2
                execute(label,before)
        for index in range(256):
            for address in (0,0x5df000):
                changed=bytearray(query);put(changed,80+index*8,address)
                label=f'real-target-{index}-{address}'
                before=initial(label,request=changed,count=COUNTS[index%len(COUNTS)])
                assert prediction(before,SIZES)[0]==4
                execute(label,before)
        table_boundaries=sorted(set((*range(16),4095,4096,4099,4100,4107,4131,4132,4139,4192,4197,4198,4199)))
        for index in table_boundaries:
            tables=bytearray(4200);tables[index]=1<<(index%8)
            label=f'real-dirty-table-{index}'
            before=initial(label,tables=tables,count=COUNTS[index%len(COUNTS)])
            assert prediction(before,SIZES)[0]==3
            execute(label,before)
        for slot in range(9):
            for bit in (0,7,31,63):
                gdt=bytearray(oracle.bootstrap_gdt());put(gdt,slot*8,word(gdt,slot*8)^(1<<bit))
                label=f'real-dirty-gdt-{slot}-{bit}'
                before=initial(label,gdt=gdt,count=COUNTS[slot%len(COUNTS)])
                assert prediction(before,SIZES)[0]==3
                execute(label,before)
        for bad_header in (False,True):
            for bad_target in (False,True):
                for dirty in (False,True):
                    request=bytearray(query)
                    if bad_header:put(request,0,1)
                    if bad_target:put(request,2120,0)
                    table=bytes([int(dirty)])+bytes(4199)
                    label=f'real-precedence-{bad_header}-{bad_target}-{dirty}'
                    execute(label,initial(label,request=request,tables=table,count=MASK))
        for status in (0,1,2,3,4,(1<<31)-1,1<<31,(1<<32)-1):
            for count in COUNTS:
                for previous in (0,0xfedcba9876543210):
                    label=f'controlled-{status}-{count}-{previous}'
                    execute(label,initial(label,count=count,previous_status=previous,randomized=True),
                            config=(status,0x800000010000002a))
        for label,lengths in shape_rows():
            for use_double in (False,True):
                name=f'{"controlled" if use_double else "real"}-shape-{label}'
                execute(name,initial(name,count=MASK),lengths=lengths,config=(0,MASK) if use_double else None)
        for count in (0,MASK):
            before=initial(f'repeated-real-{count}',count=count,previous_status=0xfedcba9876543210)
            roots=[Root(raw) for raw in before]
            execute(f'repeated-real-first-{count}',before,roots=roots)
            current=[root.read() for root in roots]
            assert prediction(current,SIZES)[0]==3
            execute(f'repeated-real-refusal-{count}',current,roots=roots)
            current=[root.read() for root in roots]
            aggregate=bytearray(current[1]);aggregate[:4200]=bytes(4200)
            roots[1].replace(bytes(aggregate))
            current=[root.read() for root in roots]
            assert prediction(current,SIZES)[0]==3
            execute(f'repeated-real-cleared-tables-{count}',current,roots=roots)
        for count in (0,MASK):
            before=initial(f'repeated-controlled-{count}',count=count,randomized=True)
            roots=[Root(raw) for raw in before]
            for index,status in enumerate((0,1<<31,(1<<32)-1,1)):
                execute(f'repeated-controlled-{count}-{index}',[root.read() for root in roots],
                        config=(status,0x800000010000002a+index),roots=roots)
        trace.close();trace=None
        source=native.SOURCE.read_bytes()
        controls=[
            ('counter',b'  one:u64 = const() {"value":1}',b'  one:u64 = const() {"value":0}',0,SIZES),
            ('counter-offset',b'  count_at:usize = const() {"value":4200}',b'  count_at:usize = const() {"value":4192}',0,SIZES),
            ('status-offset',b'  status_at:usize = const() {"value":4208}',b'  status_at:usize = const() {"value":4192}',0,SIZES),
            ('truncate-status',b'  full_status:u64 = int.cast(status) {"mode":"wrap"}',
             b'  narrow:u16 = int.cast(status) {"mode":"wrap"}\n  full_status:u64 = int.cast(narrow) {"mode":"wrap"}',1<<31,SIZES),
            ('return-zero',b'  ret(full_status)',b'  wrong:u64 = const() {"value":0}\n  ret(wrong)',1,SIZES),
            ('preclear-status',b'  jump initialize(begin_request,begin_aggregate,begin_gdt)',
             b'  premature_at:usize = const() {"value":4208}\n  premature:u64 = const() {"value":0}\n'
             b'  premature_stored:u32 = call(begin_aggregate,premature_at,premature) {"function":"descriptor_start_write_word"}\n'
             b'  jump initialize(begin_request,begin_aggregate,begin_gdt)',0,SIZES),
            ('table-offset',b'  tables_at:usize = const() {"value":0}',b'  tables_at:usize = const() {"value":8}',0,SIZES),
            ('table-width',b'  tables_bytes:usize = const() {"value":4200}',b'  tables_bytes:usize = const() {"value":4192}',0,SIZES),
            ('swapped-views',b'call(init_request,tables,init_gdt) {"function":"native_disk_init_descriptor_tables"}',
             b'call(init_request,init_gdt,tables) {"function":"native_disk_init_descriptor_tables"}',0,SIZES),
            ('bad-shape-admitted',b'  request_wanted:usize = const() {"value":2128}',b'  request_wanted:usize = const() {"value":2127}',0,(2127,4216,72)),
        ]
        retained=[]
        for name,old,new,status,lengths in controls:
            assert source.count(old)==1,name
            directory=output/('control-'+name);directory.mkdir()
            compiled=native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']),directory,name,source.replace(old,new,1))
            shared=directory/'control.so'
            linked=link_control(compiled['path'],shared)
            owner,control,reread_control=load_function(shared)
            configure_double(owner)
            retained.append((owner,reread_control))
            observation=execute(name,initial('control-'+name,count=MASK,previous_status=0xfedcba9876543210,randomized=True),
                config=(status,0x800000010000002a),lengths=lengths,chosen=control,observer=owner,expect_difference=True)
            reread_control()
            report['compiled_controls'].append(dict(observation,native=compiled,library=linked,
                source_change=dict(before=old.decode(),after=new.decode())))
        replay=verify_saved(output/'calls.jsonl.gz')
        assert replay['cases']==len(report['cases'])
        protected=protected_calls(function,controlled,double)
        protected_path=output/'protected-calls.json'
        native.write_json(protected_path,protected)
        # Reconstruct the guarded-page expectations from the retained byte images.
        saved_protected=json.loads(protected_path.read_bytes())
        assert saved_protected==protected
        for row in saved_protected['shape_cases']:
            assert tuple(row['lengths'])!=SIZES and row['actual']==MASK-21
        for row in saved_protected['guarded_cases']:
            before=[bytes.fromhex(root['before_hex'])[root['offset']:root['offset']+size]
                    for root,size in zip(row['roots'],SIZES,strict=True)]
            expected_status,expected,_=prediction(before,SIZES)
            assert row['actual']==expected_status
            for root,wanted in zip(row['roots'],expected,strict=True):
                raw=bytearray(bytes.fromhex(root['before_hex']))
                raw[root['offset']:root['offset']+len(wanted)]=wanted
                assert bytes(raw)==bytes.fromhex(root['after_hex'])
        reread();reread_double()
        native.verify(built)
        assert args.native_report.read_bytes()==native_raw
        assert identity(args.native_report)==native_identity
        assert identity(controlled_path)==report['controlled_library']
        assert [identity(path) for path in (double_object,double_wrapper)]==double_ids
        for _,check in retained:check()
        for row in report['compiled_controls']:
            assert identity(row['library']['path'])==row['library']
            path=Path(row['native']['path'])
            assert sha(path.read_bytes())==row['native']['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes())==row['native']['source_sha256']
        for name,row in inputs.items():
            assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        for row in commands:
            assert identity(row['stdout']['path'])==row['stdout']
            assert identity(row['stderr']['path'])==row['stderr']
        native_calls=replay['cases']+protected['protected_coordinator_calls']
        control_calls=len(report['compiled_controls'])
        report.update(status='PASS',ordinary_buffer_calls=replay['cases'],
            real_coordinator_calls=replay['real'],controlled_coordinator_calls=replay['controlled'],
            protected_coordinator_calls=protected['protected_coordinator_calls'],
            actual_coordinator_calls=native_calls,compiled_control_calls=control_calls,
            total_native_coordinator_calls=native_calls+control_calls,
            original_provider_admitted_calls=replay['original_provider_calls']+protected['original_provider_calls'],
            observed_controlled_import_calls=replay['controlled_import_calls'],
            repeated_root_calls=replay['repeated_root_calls'],
            complete_root_bytes_compared=sum(SIZES)*replay['cases'],guard_bytes_compared=192*replay['cases'],
            provider_u32_high_return_bits_deliberately_dirty=True,provider_u32_result_zero_extended=True,
            previous_status_observed_before_return=True,observation_tail_excluded_from_provider_view=True,
            shape_refusal_before_any_memory_access=True,readonly_request_and_guard_pages_enforced=True,
            original_provider_body_unchanged=True,controlled_provider_calls_not_credited_as_originals=True,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            attempts=identity(output/'attempts.jsonl'),protected_calls=identity(protected_path),
            protected_summary={k:v for k,v in protected.items() if k not in ('shape_cases','guarded_cases')},
            all_sources_tools_native_inputs_and_loaded_text_reread=True,
            exact_runtime_stack_proof_and_guest_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        if trace is not None:trace.close()
        native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','actual_coordinator_calls','compiled_control_calls',
        'total_native_coordinator_calls','original_provider_admitted_calls','observed_controlled_import_calls',
        'protected_coordinator_calls','repeated_root_calls','guest_executions')}))

if __name__=='__main__':
    main()
