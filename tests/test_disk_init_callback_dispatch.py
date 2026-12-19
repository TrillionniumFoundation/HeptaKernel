#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native callback dispatch, unchanged finish effects and guarded refusal paths."""
from __future__ import annotations
import argparse,ctypes as C,gzip,hashlib,json,mmap,os,secrets,shutil,signal,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_callback_dispatch_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
sha,identity=native.sha,native.identity
MASK=(1<<64)-1
SIZES=(160,512)
DOUBLE_C=ROOT/'tests/fixtures/disk_init_callback_dispatch_double.c'
LOW_STATUSES=(0,1,15,16,17,31,1<<31,(1<<32)-1)
UPPER_STATUSES=(0,1,1<<31,(1<<32)-1)
COUNTS=(0,1,(1<<32)-1,1<<32,(1<<63)-1,1<<63,MASK-1,MASK)
PROVIDER_STATUSES=(0,1,15,16,17,1<<32,(1<<32)|16,0xffffffff00000010,1<<63,MASK-21,MASK-70,MASK)

def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)

class Root:
    PREFIX=bytes(range(32))
    SUFFIX=bytes(range(223,255))
    def __init__(self,raw):
        self.size=len(raw)
        guarded=self.guarded(raw)
        self.owner=C.create_string_buffer(guarded,len(guarded))
        self.pointer=C.addressof(self.owner)+32
    @classmethod
    def guarded(cls,raw):return cls.PREFIX+bytes(raw)+cls.SUFFIX
    def read(self):
        raw=self.owner.raw
        assert raw[:32]==self.PREFIX and raw[-32:]==self.SUFFIX
        return raw[32:-32]

def prediction(before,lengths,frame_address,bridge_status,configuration=None,addresses=None):
    """Independent scalar model; authentic provider publication is stated by offsets."""
    assert len(before)==2 and tuple(map(len,before))==SIZES
    frame,runtime=before[0],bytearray(before[1])
    low=bridge_status&0xffffffff
    observations=None if configuration is None else [0]*9
    if low==16:return 16,[frame,bytes(runtime)],observations
    if low:return bridge_status,[frame,bytes(runtime)],observations
    if configuration is None:
        if tuple(lengths)!=SIZES:return MASK-21,[frame,bytes(runtime)],None
        put(runtime,16,11)
        put(runtime,40,word(runtime,40)+1)
        put(runtime,112,word(frame,112))
        put(runtime,200,frame_address)
        return 0,[frame,bytes(runtime)],None
    status,payload,write_enabled=configuration
    assert addresses is not None and len(addresses)==2
    observations=[1,addresses[0],lengths[0],addresses[1],lengths[1],
        frame_address,status,payload,write_enabled]
    if write_enabled and lengths[1]>=512:put(runtime,504,payload)
    return MASK-70 if status==16 else status,[frame,bytes(runtime)],observations

def load_function(path):
    path=Path(path);library=C.CDLL(str(path));function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64]
    function.restype=C.c_uint64
    parsed=native.elf(path.read_bytes());section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread

def configure_double(library):
    library.configure.argtypes=[C.c_uint64]*3;library.configure.restype=None
    library.observations.argtypes=[];library.observations.restype=C.c_void_p

def observed_words(library):return list(struct.unpack('<9Q',C.string_at(library.observations(),72)))

def shape_rows():
    result=[]
    for index,required in enumerate(SIZES):
        for value in (0,1,required-1,required+1,MASK):
            lengths=list(SIZES);lengths[index]=value
            result.append((f'{index}-{value}',tuple(lengths)))
    return result+[('all-zero',(0,0))]

def verify_saved(path):
    counts=dict(cases=0,real=0,controlled=0,original_provider_calls=0,
        original_provider_admitted_calls=0,controlled_provider_calls=0,repeated_root_calls=0,
        terminal_bypasses=0,error_bypasses=0)
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for line in stream:
            row=json.loads(line)
            before_guarded=[bytes.fromhex(x) for x in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(x) for x in row['after_guarded_hex']]
            before=[x[32:-32] for x in before_guarded]
            assert all(x==Root.guarded(x[32:-32]) for x in before_guarded+after_guarded)
            status,expected,observations=prediction(before,row['lengths'],row['frame_address'],
                row['bridge_status'],row['configuration'],row['addresses'])
            assert row['actual']==status and after_guarded==[Root.guarded(x) for x in expected]
            assert row['observations']==observations
            ranges=row['allocation_ranges'];assert len(ranges)==2 and ranges[0][1]<=ranges[1][0]
            counts['cases']+=1;counts['real' if row['configuration'] is None else 'controlled']+=1
            reached=int(row['bridge_status']&0xffffffff==0)
            counts['original_provider_calls' if row['configuration'] is None else 'controlled_provider_calls']+=reached
            counts['original_provider_admitted_calls']+=int(row['configuration'] is None and reached and tuple(row['lengths'])==SIZES)
            counts['terminal_bypasses']+=int(row['bridge_status']&0xffffffff==16)
            counts['error_bypasses']+=int(row['bridge_status']&0xffffffff not in (0,16))
            counts['repeated_root_calls']+=int(row['repeated_root'])
    return dict(counts,complete_guarded_roots_replayed=True,native_calls_added=0)

def protected_calls(function,controlled,double):
    reader,writer=os.pipe();child=os.fork()
    if child==0:
        os.close(reader);signal.alarm(60)
        result=dict(status='FAIL',inaccessible_cases=[],guarded_cases=[]);code=2
        try:
            libc=C.CDLL(None,use_errno=True)
            libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
            libc.mmap.restype=C.c_void_p
            libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
            libc.munmap.argtypes=[C.c_void_p,C.c_size_t];libc.munmap.restype=C.c_int
            page=mmap.PAGESIZE
            inaccessible=[int(libc.mmap(None,page,0,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,-1,0)) for _ in SIZES]
            assert all(x not in (0,MASK) for x in inaccessible) and len(set(inaccessible))==2
            bypass=(16,0xffffffff00000010,1,0x8000000000000001,MASK-21,MASK)
            normal=(0,1<<32,0xffffffff00000000)
            configurations=[(inaccessible,list([('exact',SIZES),*shape_rows()])),([0,0],[('zero',(0,0))])]
            for pointers,lengths_rows in configurations:
                for label,lengths in lengths_rows:
                    statuses=bypass+(() if tuple(lengths)==SIZES else normal)
                    for bridge in statuses:
                        for kind,chosen in (('original',function),('controlled',controlled)):
                            if kind=='controlled':double.configure(16,0xabcdef0123456789,0)
                            actual=int(chosen(pointers[0],lengths[0],pointers[1],lengths[1],MASK,bridge))
                            low=bridge&0xffffffff
                            wanted=16 if low==16 else bridge if low else MASK-(70 if kind=='controlled' else 21)
                            assert actual==wanted
                            observation=observed_words(double) if kind=='controlled' else None
                            if kind=='controlled':
                                assert observation==([0]*9 if low else [1,pointers[0],lengths[0],pointers[1],lengths[1],MASK,16,0xabcdef0123456789,0])
                            result['inaccessible_cases'].append(dict(name=label,kind=kind,pointers=pointers,
                                lengths=lengths,bridge_status=bridge,actual=actual,observations=observation))
            for pointer in inaccessible:assert libc.munmap(pointer,page)==0
            for right in (False,True):
                for bridge in (0,0xffffffff00000000):
                    frame=bytearray(hashlib.shake_256(f'protected-{right}-{bridge}'.encode()).digest(160))
                    runtime=bytearray(hashlib.shake_256(bytes(frame)).digest(512));put(runtime,40,MASK)
                    before=list(map(bytes,(frame,runtime)))
                    frame_address=0x800000010000002a
                    expected_status,expected,_=prediction(before,SIZES,frame_address,bridge)
                    mappings=[];pointers=[];records=[]
                    for index,raw in enumerate(before):
                        allocation=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                        base=C.addressof(C.c_char.from_buffer(allocation))
                        assert libc.mprotect(base,page,0)==0 and libc.mprotect(base+2*page,page,0)==0
                        offset=page-len(raw) if right else 0
                        initial=bytearray(b'\xc7'*page);initial[offset:offset+len(raw)]=raw
                        C.memmove(base+page,bytes(initial),page)
                        if index==0:assert libc.mprotect(base+page,page,mmap.PROT_READ)==0
                        mappings.append((allocation,base,offset));pointers.append(base+page+offset)
                        records.append(dict(offset=offset,before_hex=bytes(initial).hex()))
                    actual=int(function(pointers[0],160,pointers[1],512,frame_address,bridge))
                    assert actual==expected_status
                    for index,(allocation,base,offset) in enumerate(mappings):
                        after=C.string_at(base+page,page)
                        wanted=bytearray(bytes.fromhex(records[index]['before_hex']))
                        wanted[offset:offset+SIZES[index]]=expected[index]
                        assert after==wanted
                        records[index]['after_hex']=after.hex();allocation.close()
                    result['guarded_cases'].append(dict(right_aligned=right,bridge_status=bridge,
                        frame_address=frame_address,actual=actual,roots=records))
            result.update(status='PASS',readonly_frame_calls=len(result['guarded_cases']),
                protected_native_calls=len(result['inaccessible_cases'])+len(result['guarded_cases']))
            code=0
        except BaseException as error:result.update(error=repr(error))
        raw=json.dumps(result).encode()
        while raw:
            count=os.write(writer,raw);assert count>0;raw=raw[count:]
        os.close(writer);os._exit(code)
    os.close(writer);raw=bytearray()
    while True:
        chunk=os.read(reader,65536)
        if not chunk:break
        raw.extend(chunk);assert len(raw)<4*1024*1024
    os.close(reader);_,status=os.waitpid(child,0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(status,raw[-2000:])
    result=json.loads(raw);assert result['status']=='PASS' and result['readonly_frame_calls']==4
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-callback-dispatch-host.v1',status='FAIL',
        output=str(output),runtime_qualified=False,guest_executions=0,privileged_operations=0,
        host_physical_authority_claimed=False,full_linux_acceptance='HOLD',cases=[],compiled_controls=[])
    trace=None
    try:
        native_raw=args.native_report.read_bytes();native_id=identity(args.native_report)
        built=native.verify(json.loads(native_raw));report['native_report']=native_id
        inputs={str(p.relative_to(ROOT)):identity(p) for p in sorted({Path(__file__).resolve(),DOUBLE_C,
            ROOT/'tools/hia_object_snapshot.py',*native.source_paths()})}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld','nm')}
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        commands=[];report['commands']=commands
        def command(argv,*,pass_fds=()):
            argv=list(map(str,argv));r=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=pass_fds)
            index=len(commands);stdout=output/f'command-{index}.stdout';stderr=output/f'command-{index}.stderr'
            stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
            commands.append(dict(argv=argv,returncode=r.returncode,stdout=identity(stdout),stderr=identity(stderr)))
            assert r.returncode==0 and not r.stderr,commands[-1]
            return r.stdout
        double_object=output/'provider-observer.o'
        command([tools['cc']['path'],'-O2','-fPIC','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-Wall','-Wextra','-Werror','-c',DOUBLE_C,'-o',double_object])
        double_id=identity(double_object)
        def link_control(caller,destination):
            paths=[Path(caller),double_object];hashes=[sha(p.read_bytes()) for p in paths]
            with sealed_objects(paths,hashes) as sealed:
                command([tools['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',destination,
                    *sealed['paths']],pass_fds=sealed['descriptors'])
                verify_originals(paths,sealed['payloads'])
            assert not command([tools['nm']['path'],'-u',destination])
            return identity(destination)
        controlled_path=output/'controlled-provider.so'
        report['controlled_library']=link_control(built['caller']['path'],controlled_path)
        report['controlled_provider_kind']='host-only C observer with arbitrary full-u64 result; never credited as original provider'
        library,function,reread=load_function(built['shared_library']['path'])
        double,controlled,reread_double=load_function(controlled_path);configure_double(double)
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed);report['seed']=identity(output/'seed.bin')
        def initial(label,*,count=MASK,result=MASK):
            raws=[bytearray(hashlib.shake_256(seed+label.encode()+bytes([i])).digest(size)) for i,size in enumerate(SIZES)]
            put(raws[0],112,result);put(raws[1],40,count)
            return list(map(bytes,raws))
        trace=gzip.open(output/'calls.jsonl.gz','wb')
        attempts=(output/'attempts.jsonl').open('w',encoding='utf-8')
        def execute(label,before,*,lengths=SIZES,bridge=0,frame_address=MASK,config=None,roots=None,
                    chosen=None,observer=None,expect_difference=False):
            repeated=roots is not None
            roots=[Root(raw) for raw in before] if roots is None else roots
            assert [root.read() for root in roots]==before
            addresses=[r.pointer for r in roots]
            ranges=sorted([C.addressof(r.owner),C.addressof(r.owner)+len(r.owner)] for r in roots)
            assert ranges[0][1]<=ranges[1][0]
            call=chosen if chosen is not None else controlled if config is not None else function
            observer=double if observer is None else observer
            if config is not None:observer.configure(*config)
            wanted,expected,expected_observed=prediction(before,lengths,frame_address,bridge,config,addresses)
            before_guarded=[r.owner.raw for r in roots]
            attempts.write(json.dumps(dict(name=label,stage='before_call',bridge_status=bridge,
                lengths=lengths,configuration=config,compiled_control=expect_difference))+'\n');attempts.flush()
            actual=int(call(addresses[0],lengths[0],addresses[1],lengths[1],frame_address,bridge))
            after_guarded=[r.owner.raw for r in roots];after=[r.read() for r in roots]
            observations=observed_words(observer) if config is not None else None
            attempts.write(json.dumps(dict(name=label,stage='returned',actual=actual))+'\n');attempts.flush()
            equal=actual==wanted and after==expected and observations==expected_observed
            if expect_difference:
                assert not equal,(label,'incorrect compiled dispatch escaped oracle')
                return dict(name=label,detected=True,actual=actual,expected=wanted,
                    observations=observations,expected_observations=expected_observed,
                    actual_root_sha256=[sha(x) for x in after],expected_root_sha256=[sha(x) for x in expected])
            assert equal,(label,actual,wanted,observations,expected_observed)
            assert after[0]==before[0]
            row=dict(name=label,lengths=lengths,bridge_status=bridge,frame_address=frame_address,
                configuration=config,addresses=addresses,allocation_ranges=ranges,actual=actual,
                observations=observations,repeated_root=repeated,
                before_guarded_hex=[x.hex() for x in before_guarded],after_guarded_hex=[x.hex() for x in after_guarded])
            trace.write((json.dumps(row,sort_keys=True)+'\n').encode());trace.flush()
            report['cases'].append(dict(name=label,result=actual,bridge_status=bridge,
                provider='original-HIA' if config is None else 'controlled-import',lengths=lengths))
            return after
        bridges=[(upper<<32)|low for upper in UPPER_STATUSES for low in LOW_STATUSES]
        for index,bridge in enumerate(bridges):
            label=f'real-routing-{bridge}'
            execute(label,initial(label,count=COUNTS[index%len(COUNTS)]),bridge=bridge,
                frame_address=(0,0x800000010000002a,MASK)[index%3])
        for upper in UPPER_STATUSES:
            for count in COUNTS:
                for value in (0,1,(1<<32)-1,1<<32,1<<63,MASK):
                    label=f'real-publication-{upper}-{count}-{value}'
                    execute(label,initial(label,count=count,result=value),bridge=upper<<32,
                        frame_address=value^0x800000010000002a)
        shape_bridges=(0,1<<32,16,0xffffffff00000010,1,0x8000000000000001)
        for label,lengths in shape_rows():
            for bridge in shape_bridges:
                name=f'real-shape-{label}-{bridge}'
                execute(name,initial(name),lengths=lengths,bridge=bridge)
        roots=[Root(raw) for raw in initial('repeated',count=MASK)]
        for index,bridge in enumerate((0,0xffffffff00000000,16,0x8000000000000001,0)):
            execute(f'repeated-{index}',[r.read() for r in roots],roots=roots,bridge=bridge,frame_address=index)
        for index,bridge in enumerate(bridges):
            for status in PROVIDER_STATUSES:
                name=f'controlled-routing-{bridge}-{status}'
                execute(name,initial(name),bridge=bridge,config=(status,0x800000010000002a^status,1),
                    frame_address=(MASK-index)&MASK)
        for label,lengths in shape_rows():
            for bridge in shape_bridges:
                for status in (0,16,0xffffffff00000010):
                    name=f'controlled-shape-{label}-{bridge}-{status}'
                    execute(name,initial(name),lengths=lengths,bridge=bridge,config=(status,MASK^status,1))
        source=native.SOURCE.read_bytes()
        controls=[
            ('terminal-low',b'terminal_low:u32 = const() {"value":16}',b'terminal_low:u32 = const() {"value":17}',0xffffffff00000010,0),
            ('always-normal',b'bridge_low:u32 = int.cast(bridge_status) {"mode":"wrap"}',b'bridge_low:u32 = const() {"value":0}',0x8000000000000001,0),
            ('truncate-diagnostic',b'  ret(refused_status)',b'  narrow:u32 = int.cast(refused_status) {"mode":"wrap"}\n  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n  ret(widened)',0x8000000000000001,0),
            ('provider-collision',b'  protocol_error:u64 = const() {"value":18446744073709551545}',b'  protocol_error:u64 = const() {"value":16}',0,16),
            ('provider-low32-collision',b'  collision:bool = compare.eq(status,reserved_action)',b'  low:u32 = int.cast(status) {"mode":"wrap"}\n  widened:u64 = int.cast(low) {"mode":"wrap"}\n  collision:bool = compare.eq(widened,reserved_action)',0,0xffffffff00000010),
            ('frame-scalar',b'  status:u64 = call(finish_frame,finish_runtime,finish_address)',b'  wrong_address:u64 = const() {"value":0}\n  status:u64 = call(finish_frame,finish_runtime,wrong_address)',0,0),
            ('duplicate-provider',b'  status:u64 = call(finish_frame,finish_runtime,finish_address) {"function":"native_disk_init_callback_finish"}',b'  extra:u64 = call(finish_frame,finish_runtime,finish_address) {"function":"native_disk_init_callback_finish"}\n  status:u64 = call(finish_frame,finish_runtime,finish_address) {"function":"native_disk_init_callback_finish"}',0,0),
            ('terminal-action',b'  action:u64 = const() {"value":16}',b'  action:u64 = const() {"value":17}',16,0),
        ]
        retained=[]
        for name,old,new,bridge,status in controls:
            assert source.count(old)==1,name
            directory=output/('control-'+name);directory.mkdir()
            compiled=native.unified.strict.compile_twice(Path(built['compilers']['disjoint']['path']),
                directory,name,source.replace(old,new,1))
            linked=link_control(compiled['path'],directory/'control.so')
            owner,chosen,check=load_function(linked['path']);configure_double(owner);retained.append((owner,check))
            execute('witness-'+name,initial('control-'+name),bridge=bridge,config=(status,0x800000010000002a,1))
            observation=execute(name,initial('control-'+name),bridge=bridge,config=(status,0x800000010000002a,1),
                chosen=chosen,observer=owner,expect_difference=True)
            check();report['compiled_controls'].append(dict(observation,native=compiled,library=linked,
                source_change=dict(before=old.decode(),after=new.decode())))
        trace.close();trace=None
        attempts.close()
        replay=verify_saved(output/'calls.jsonl.gz');assert replay['cases']==len(report['cases'])==885
        protected=protected_calls(function,controlled,double)
        assert protected['protected_native_calls']==232
        native.write_json(output/'protected-calls.json',protected)
        saved=json.loads((output/'protected-calls.json').read_bytes());assert saved==protected
        protected_original=protected_controlled=protected_admitted=0
        for row in saved['inaccessible_cases']:
            low=row['bridge_status']&0xffffffff
            wanted=16 if low==16 else row['bridge_status'] if low else MASK-(70 if row['kind']=='controlled' else 21)
            assert row['actual']==wanted
            if row['kind']=='original':protected_original+=int(low==0)
            else:protected_controlled+=int(low==0)
        for row in saved['guarded_cases']:
            before=[bytes.fromhex(r['before_hex'])[r['offset']:r['offset']+size] for r,size in zip(row['roots'],SIZES,strict=True)]
            wanted,expected,_=prediction(before,SIZES,row['frame_address'],row['bridge_status'])
            assert row['actual']==wanted
            for r,raw in zip(row['roots'],expected,strict=True):
                full=bytearray(bytes.fromhex(r['before_hex']));full[r['offset']:r['offset']+len(raw)]=raw
                assert full==bytes.fromhex(r['after_hex'])
            protected_original+=1;protected_admitted+=1
        reread();reread_double();native.verify(built)
        assert args.native_report.read_bytes()==native_raw and identity(args.native_report)==native_id
        assert identity(controlled_path)==report['controlled_library'] and identity(double_object)==double_id
        for _,check in retained:check()
        for row in report['compiled_controls']:
            assert identity(row['library']['path'])==row['library']
            path=Path(row['native']['path']);assert sha(path.read_bytes())==row['native']['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes())==row['native']['source_sha256']
        for name,row in inputs.items():
            assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        for row in commands:
            assert identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
        report.update(status='PASS',ordinary_buffer_calls=replay['cases'],
            real_dispatch_calls=replay['real'],controlled_dispatch_calls=replay['controlled'],
            protected_dispatch_calls=protected['protected_native_calls'],compiled_control_calls=len(controls),
            total_native_dispatch_calls=replay['cases']+protected['protected_native_calls']+len(controls),
            original_provider_calls=replay['original_provider_calls']+protected_original,
            original_provider_admitted_calls=replay['original_provider_admitted_calls']+protected_admitted,
            controlled_provider_calls=replay['controlled_provider_calls']+protected_controlled,
            repeated_root_calls=replay['repeated_root_calls'],complete_root_bytes_compared=sum(SIZES)*replay['cases'],
            guard_bytes_compared=128*replay['cases'],bridge_classification_uses_low32=True,
            nonterminal_diagnostics_preserve_full_u64=True,exact_provider_action_collision_refused=True,
            terminal_and_bridge_error_bypass_all_root_access=True,normal_shape_admission_owned_by_original_provider=True,
            readonly_frame_and_guard_pages_enforced=True,original_provider_body_and_specification_unchanged=True,
            provider_effects_preserved_without_rollback=True,controlled_calls_not_credited_as_originals=True,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            attempts=identity(output/'attempts.jsonl'),protected_calls=identity(output/'protected-calls.json'),
            all_sources_tools_native_inputs_and_loaded_text_reread=True,
            exact_runtime_stack_proof_and_guest_qualification_pending=True)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        native.write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','ordinary_buffer_calls','protected_dispatch_calls',
        'compiled_control_calls','total_native_dispatch_calls','original_provider_calls',
        'original_provider_admitted_calls','controlled_provider_calls','guest_executions')}))

if __name__=='__main__':main()
