#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify actual fetch/ELF composition and separately labelled import controls."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec-start tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as native
import test_disk_init_exec_fetch as fetch_model
import test_disk_init_exec_prepare as prepare_model
import ext2_fixture_support as fixtures
from virtio_blk_legacy_support import elf
MASK=(1<<64)-1
DISK,RUNTIME,LATE,IMAGE,IMAGE_AT=4194304,512,66792,65536,1256
SIZES=(DISK,RUNTIME,LATE)
DOUBLE=ROOT/'tests/fixtures/disk_init_exec_start_double.c'
sha,identity=native.sha,native.identity
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def words(*values):return struct.pack('<'+'Q'*len(values),*(v&MASK for v in values))

class Root:
    def __init__(self,raw):
        self.payload=bytes(raw);self.owner=C.create_string_buffer(self.guarded(raw),len(raw)+64)
        self.pointer=C.addressof(self.owner)+32
    @staticmethod
    def guarded(raw):return b'\x69'*32+bytes(raw)+b'\xb7'*32
    def read(self):
        raw=self.owner.raw
        assert raw[:32]==b'\x69'*32 and raw[-32:]==b'\xb7'*32
        return raw[32:-32]

class Blobs:
    def __init__(self,path):self.path=path;path.mkdir();self.records={}
    def put(self,raw):
        digest=sha(raw)
        if digest not in self.records:
            target=self.path/(digest+'.bin.gz');target.write_bytes(gzip.compress(raw,compresslevel=1,mtime=0))
            assert gzip.decompress(target.read_bytes())==raw
            self.records[digest]=dict(sha256=digest,bytes=len(raw),compressed=identity(target))
        return dict(sha256=digest,bytes=len(raw))

def real_prediction(before,case,lengths):
    disk,runtime,late=before;after=[disk,bytearray(runtime),bytearray(late)]
    if tuple(lengths)!=SIZES:return 1,list(map(bytes,after)),[]
    if any(runtime[256:]):
        put(after[1],24,word(runtime,304));return 2,list(map(bytes,after)),['fetch']
    status,work,image,_=fetch_model.expected(runtime[:256],case['stat_return'],case['stat_reply'],
        case['read_return'],case['read_payload'])
    assert late[IMAGE_AT:]==b'\xa5'*IMAGE
    after[1][:]=work;after[2][IMAGE_AT:]=image
    if status:
        put(after[1],24,word(work,304));return 2,list(map(bytes,after)),['fetch']
    size=word(work,160)
    result,prepared,_=prepare_model.expected(image,work,late[:152],[size,RUNTIME,152])
    after[1][:]=prepared[1];after[2][:152]=prepared[2]
    if result:put(after[1],24,result)
    return (3 if result else 0),list(map(bytes,after)),['fetch','prepare']

def controlled_prediction(before,config,lengths):
    disk,runtime,late=before;after=[disk,bytearray(runtime),bytearray(late)];boundary=bytearray(128)
    if tuple(lengths)!=SIZES:return 1,list(map(bytes,after)),[],bytes(boundary)
    fetched,diagnostic,size,prepared=config;calls=['fetch']
    boundary[:64]=words(DISK,RUNTIME,IMAGE,word(runtime,16),word(runtime,64),word(runtime,72),word(runtime,24),1)
    put(after[1],16,6);put(after[1],64,word(runtime,64)+2);put(after[1],160,size)
    put(after[1],256,0xd15c);put(after[1],304,diagnostic)
    for offset,value in ((0,0xa1),(1,0xb2),(65534,0xc3),(65535,0xd4)):after[2][IMAGE_AT+offset]=value
    if fetched:
        put(after[1],24,diagnostic);return 2,list(map(bytes,after)),calls,bytes(boundary)
    if size>IMAGE:
        put(after[1],24,-22);return 3,list(map(bytes,after)),calls,bytes(boundary)
    calls.append('prepare')
    boundary[64:]=words(size,RUNTIME,152,6,word(runtime,64)+2,word(runtime,72),word(runtime,24),1)
    put(after[1],16,7);put(after[1],72,word(runtime,72)+1)
    after[2][:32]=words(0x400000af,64,56,2)
    if prepared:put(after[1],24,prepared)
    else:
        after[2][32:72]=words(0x40002000,0x400000af,0x40000040,56,2);put(after[1],168,0x400000af)
    return (3 if prepared else 0),list(map(bytes,after)),calls,bytes(boundary)

def load_function(path):
    path=Path(path);library=C.CDLL(str(path));function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint32
    parsed=elf(path.read_bytes());section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():assert C.string_at(base+section['address'],section['size'])==section['data']
    reread();return library,function,reread

def source_paths():
    paths={Path(__file__).resolve(),DOUBLE,*native.own_source_paths()}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return sorted(paths)

def write_payload(fixture,index,label,payload):
    out=fixture['output'];image=fixture['image'];commands=fixture['commands'];env=fixture['env'];tools=fixture['tools']
    path=out/f'elf-{index}.bin';path.write_bytes(payload)
    if index:fixtures.command(out,f'rm-elf-{index}',[tools['debugfs'],'-w','-R','rm /bin/init',image],commands,env=env)
    fixtures.command(out,f'write-elf-{index}',[tools['debugfs'],'-w','-R','write '+fixtures._quote(path)+' /bin/init',image],commands,env=env)
    stat=fixtures.command(out,f'stat-elf-{index}',[tools['debugfs'],'-R','stat /bin/init',image],commands,env=env)
    metadata=fixtures.debugfs_metadata(stat.decode(),fixture['block_size']);assert metadata[2]==len(payload)
    dumped=out/f'dump-elf-{index}.bin'
    fixtures.command(out,f'dump-elf-{index}',[tools['debugfs'],'-R','dump /bin/init '+fixtures._quote(dumped),image],commands,env=env)
    assert dumped.read_bytes()==payload
    fixtures.command(out,f'fsck-elf-{index}',[tools['e2fsck'],'-fn',image],commands,env=env)
    return dict(name=f'elf-{fixture["block_size"]}-{label}',disk=image.read_bytes(),stat_return=48,
        stat_reply=words(*metadata),read_return=len(payload),read_payload=payload)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native-report',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args();args.native_report=args.native_report.resolve();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-exec-start-host.v1',status='FAIL',output=str(out),
        runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD',cases=[],
        attempted_real_coordinator_calls=0,attempted_controlled_coordinator_calls=0)
    stream=None
    try:
        built=native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report']=identity(args.native_report)
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={name:identity(fixtures.executable(name)) for name in ('cc','ld','nm','mke2fs','debugfs','e2fsck')}
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        obj=out/'provider-double.o';shared=out/'caller-double.so'
        commands=[]
        def command(argv):
            run=subprocess.run(list(map(str,argv)),capture_output=True,timeout=60)
            number=len(commands)
            (out/f'control-command-{number}.stdout').write_bytes(run.stdout)
            (out/f'control-command-{number}.stderr').write_bytes(run.stderr)
            commands.append(dict(argv=list(map(str,argv)),returncode=run.returncode,
                stdout=identity(out/f'control-command-{number}.stdout'),stderr=identity(out/f'control-command-{number}.stderr')))
            assert run.returncode==0 and not run.stderr
        command([tools['cc']['path'],'-O2','-fPIC','-fno-stack-protector','-Wall','-Wextra','-Werror','-c',DOUBLE,'-o',obj])
        paths=[Path(built['caller']['path']),obj];hashes=[built['caller']['object_sha256'],sha(obj.read_bytes())]
        with native.sealed_objects(paths,hashes) as sealed:
            argv=[tools['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),*sealed['paths']]
            run=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=sealed['descriptors'])
            (out/'control-link.stdout').write_bytes(run.stdout);(out/'control-link.stderr').write_bytes(run.stderr)
            assert run.returncode==0 and not run.stderr;native.verify_originals(paths,sealed['payloads'])
            commands.append(dict(argv=list(map(str,argv)),returncode=run.returncode,sealed_sha256=sealed['sha256'],seals=sealed['seals']))
        assert not subprocess.check_output([tools['nm']['path'],'-u',str(shared)])
        report.update(commands=commands,controlled_library=identity(shared))
        library,function,reread=load_function(built['shared_library']['path'])
        double,controlled,reread_double=load_function(shared)
        double.configure.argtypes=[C.c_void_p]*3+[C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint64]
        double.configure.restype=None;double.observations.restype=C.c_uint64;double.observed_boundaries.restype=C.c_void_p
        seed=secrets.token_bytes(32);(out/'seed.bin').write_bytes(seed)
        frozen=time.monotonic_ns();report.update(seed=identity(out/'seed.bin'),frozen_monotonic_ns=frozen)
        blobs=Blobs(out/'roots');stream=gzip.GzipFile(filename=str(out/'trace.jsonl.gz'),mode='wb',mtime=0)
        real_count=controlled_count=0
        report['status']='RUNNING';native.write_json(out/'report.json',report)
        def journal(row):
            with (out/'attempts.jsonl').open('a') as journal_stream:
                journal_stream.write(json.dumps(row,sort_keys=True)+'\n')
        def initial(name,disk,load_count=None):
            tag=seed+name.encode();runtime=bytearray(hashlib.shake_256(tag).digest(256)+bytes(256))
            index=len(report['cases']);counts=(0,1,MASK-1,MASK)
            put(runtime,64,counts[index%4]);put(runtime,72,counts[(index//4)%4] if load_count is None else load_count)
            late=hashlib.shake_256(tag+b'late').digest(IMAGE_AT)+b'\xa5'*IMAGE
            return [bytes(disk),bytes(runtime),late]
        def invoke(name,before,case=None,config=None,lengths=SIZES,roots=None):
            nonlocal real_count,controlled_count
            assert tuple(map(len,before))==SIZES
            roots=[Root(raw) for raw in before] if roots is None else roots
            assert [r.read() for r in roots]==before
            ranges=sorted((C.addressof(r.owner),C.addressof(r.owner)+len(r.owner)) for r in roots)
            assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            before_saved=[blobs.put(r.owner.raw) for r in roots]
            if config is None:
                wanted,expected,calls=real_prediction(before,case,lengths);call=function;boundary=None
            else:
                wanted,expected,calls,boundary=controlled_prediction(before,config,lengths);call=controlled
                double.configure(*(r.pointer for r in roots),*config)
            model=dict(configuration=list(config)) if config is not None else dict(
                stat_return=case.get('stat_return',0),stat_reply_hex=case.get('stat_reply',b'').hex(),
                read_return=case.get('read_return',0),read_payload=blobs.put(case.get('read_payload',b'')))
            counter='attempted_controlled_coordinator_calls' if config is not None else 'attempted_real_coordinator_calls'
            report[counter]+=1
            attempt=report['attempted_real_coordinator_calls']+report['attempted_controlled_coordinator_calls']-1
            journal(dict(stage='before_call',attempt=attempt,name=name,lengths=list(lengths),
                before=before_saved,model=model,expected_result=wanted,expected_calls=calls))
            result=int(call(*(v for r,n in zip(roots,lengths,strict=True) for v in (r.pointer,n))))
            after_saved=[blobs.put(r.owner.raw) for r in roots]
            journal(dict(stage='returned',attempt=attempt,name=name,result=result,after=after_saved))
            actual=[r.read() for r in roots]
            assert result==wanted,(name,result,wanted)
            assert actual==expected,(name,'complete roots',[(i,next((j for j,(x,y) in enumerate(zip(a,b)) if x!=y),None)) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b])
            assert actual[0]==before[0] and actual[2][152:IMAGE_AT]==before[2][152:IMAGE_AT]
            observed=None
            if config is not None:
                state=int(double.observations());assert state>>32==0,(name,'import arguments/order',state)
                actual_calls=['fetch']*(state&65535)+['prepare']*((state>>16)&65535)
                observed=C.string_at(double.observed_boundaries(),128)
                assert actual_calls==calls and observed==boundary,(name,'import boundary trace')
                controlled_count+=1
            else:real_count+=1
            row=dict(index=len(report['cases']),name=name,status='PASS',provider='controlled-imports' if config is not None else 'five-original-HIA-providers',
                lengths=list(lengths),actual=result,expected=wanted,expected_calls=calls,model=model,
                before=before_saved,after=after_saved,
                expected_roots=[blobs.put(Root.guarded(raw)) for raw in expected],
                import_boundary_hex=observed.hex() if observed is not None else None,
                complete_root_bytes_compared=sum(SIZES),guard_bytes_compared=192,guards_retained_in_root_blobs=True,
                preserved_late_gap_bytes=IMAGE_AT-152,roots_physically_disjoint=True)
            stream.write((json.dumps(row,sort_keys=True)+'\n').encode())
            stream.flush()
            report['cases'].append({k:v for k,v in row.items() if k not in ('before','after','expected_roots','model','import_boundary_hex')})
            if len(report['cases'])%32==0:
                native.write_json(out/'roots/index.json',blobs.records)
                native.write_json(out/'report.json',report)
            return expected,roots

        base_disk=bytes(DISK)
        for root_index,required in enumerate(SIZES):
            for length in (0,1,required-1,required+1,MASK):
                name=f'controlled-shape-{root_index}-{length}';lengths=list(SIZES);lengths[root_index]=length
                invoke(name,initial(name,base_disk),config=(0,0,176,0),lengths=lengths)
            name=f'original-shape-{root_index}';lengths=list(SIZES);lengths[root_index]=required-1
            invoke(name,initial(name,base_disk),case={},lengths=lengths)
        invoke('all-shapes-invalid',initial('all-shapes-invalid',base_disk),config=(0,0,176,0),lengths=(0,0,0))
        for status in (1,2,3,4,5,1<<31,(1<<32)-1):
            for diagnostic in (0,1,(1<<32)-1,1<<32,1<<63,MASK):
                name=f'controlled-fetch-{status}-{diagnostic}'
                invoke(name,initial(name,base_disk),config=(status,diagnostic,176,0xdeadbeef00000000))
        for size in (0,1,176,65536,65537,1<<63,MASK):
            for status in (0,1,2,(1<<32)-1,1<<32,1<<63,MASK-7,MASK):
                name=f'controlled-prepare-{size}-{status}'
                invoke(name,initial(name,base_disk),config=(0,0x8000000100000000,size,status))
        for offset in (256,304,511):
            name=f'original-fetch-busy-{offset}';before=initial(name,base_disk);work=bytearray(before[1])
            if offset==304:put(work,offset,0xfedcba9876543210)
            else:work[offset]=1
            before[1]=bytes(work);invoke(name,before,case={})
        selected_labels={'valid-176-0-count-0',f'valid-4096-4096-count-{MASK}','maximum-image',
            'magic','entry-outside','dynamic-type','data-memory-small','data-address','headers-not-covered','truncated-175'}
        selected=[case for case in prepare_model.real_cases() if case['label'] in selected_labels]
        assert len(selected)==len(selected_labels)
        for block_size in (1024,4096):
            fixture=fetch_model.make_fixture(out/f'ext2-{block_size}',block_size,seed,frozen)
            for case in fetch_model.real_cases(fixture):
                invoke(case['name'],initial(case['name'],case['disk']),case=case)
            native.write_json(fixture['output']/'fixture-commands.json',fixture['commands'])
            elf_fixture=fetch_model.make_fixture(out/f'elf-ext2-{block_size}',block_size,seed,frozen)
            for i,spec in enumerate(selected):
                case=write_payload(elf_fixture,i,spec['label'],spec['image']);name=case['name']
                before=initial(name,case['disk'],spec.get('count'));expected,roots=invoke(name,before,case=case)
                if spec['label']=='valid-176-0-count-0':
                    assert word(expected[1],168)==0x400000af
                    invoke(name+'-replay',expected,case=case,roots=roots)
                    for count in (MASK-1,MASK):
                        label=name+f'-both-counts-{count}';before=initial(label,case['disk'])
                        work=bytearray(before[1]);put(work,64,count);put(work,72,count);before[1]=bytes(work)
                        invoke(label,before,case=case)
            native.write_json(elf_fixture['output']/'fixture-commands.json',elf_fixture['commands'])
        stream.close();stream=None
        native.write_json(out/'roots/index.json',blobs.records)
        replay=verify_saved(out)
        assert replay['cases']==real_count+controlled_count==len(report['cases'])
        reread();reread_double();native.verify(built)
        assert identity(args.native_report)==report['native_report'] and identity(shared)==report['controlled_library']
        for name,row in inputs.items():
            assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        report.update(status='PASS',real_coordinator_calls=real_count,controlled_coordinator_calls=controlled_count,
            native_original_provider_objects=5,controlled_provider_execution_not_credited_as_originals=True,
            actual_coordinator_calls=real_count+controlled_count,complete_root_bytes_compared=sum(SIZES)*len(report['cases']),
            guard_bytes_compared_and_retained=192*len(report['cases']),preserved_gap_bytes_compared=1104*len(report['cases']),
            independent_trace_readback=replay,trace=identity(out/'trace.jsonl.gz'),blob_index=identity(out/'roots/index.json'),
            attempts=identity(out/'attempts.jsonl'),
            all_sources_tools_and_native_artifacts_reread=True,complete_loaded_native_text_reread=True,
            actual_runtime_stack_proof_and_guest_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if stream is not None:stream.close()
        if 'blobs' in locals():native.write_json(out/'roots/index.json',blobs.records)
        if (out/'attempts.jsonl').is_file():report['attempts']=identity(out/'attempts.jsonl')
        native.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','real_coordinator_calls','controlled_coordinator_calls',
        'actual_coordinator_calls','complete_root_bytes_compared','guard_bytes_compared_and_retained')}))

def verify_saved(output):
    """Recompose every expected root from retained inputs and independent models."""
    index=json.loads((output/'roots/index.json').read_bytes());seen=set();guarded_seen=set();payload_seen=set()
    def read(row,*,guarded):
        receipt=index[row['sha256']];assert receipt['bytes']==row['bytes']
        path=Path(receipt['compressed']['path']);assert identity(path)==receipt['compressed']
        raw=gzip.decompress(path.read_bytes());assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        seen.add(row['sha256']);(guarded_seen if guarded else payload_seen).add(row['sha256']);return raw
    count=0;real=controlled=0
    with gzip.open(output/'trace.jsonl.gz','rt') as stream, (output/'attempts.jsonl').open() as attempts:
        for line in stream:
            row=json.loads(line);assert row['index']==count
            attempted,returned=json.loads(next(attempts)),json.loads(next(attempts))
            assert attempted==dict(stage='before_call',attempt=count,name=row['name'],lengths=row['lengths'],
                before=row['before'],model=row['model'],expected_result=row['expected'],expected_calls=row['expected_calls'])
            assert returned==dict(stage='returned',attempt=count,name=row['name'],result=row['actual'],after=row['after'])
            before_guarded=[read(r,guarded=True) for r in row['before']];after=[read(r,guarded=True) for r in row['after']]
            for raw,size in zip(before_guarded,SIZES,strict=True):
                assert len(raw)==size+64 and raw[:32]==b'\x69'*32 and raw[-32:]==b'\xb7'*32
            before=[r[32:-32] for r in before_guarded];model=row['model']
            if 'configuration' in model:
                wanted,expected,calls,boundary=controlled_prediction(before,model['configuration'],row['lengths'])
                assert row['import_boundary_hex']==boundary.hex();controlled+=1
            else:
                case=dict(stat_return=model['stat_return'],stat_reply=bytes.fromhex(model['stat_reply_hex']),
                    read_return=model['read_return'],read_payload=read(model['read_payload'],guarded=False))
                wanted,expected,calls=real_prediction(before,case,row['lengths']);real+=1
            expected=[Root.guarded(r) for r in expected]
            assert after==expected==[read(r,guarded=True) for r in row['expected_roots']]
            assert row['actual']==row['expected']==wanted and row['expected_calls']==calls
            count+=1
        assert next(attempts,None) is None
    assert seen==set(index)==guarded_seen|payload_seen
    return dict(status='PASS',cases=count,real_cases=real,controlled_cases=controlled,
        guarded_root_blobs=len(guarded_seen),model_payload_blobs=len(payload_seen),retained_blobs=len(seen),guard_bytes_replayed=192*count,new_native_executions=0,new_guest_executions=0)

if __name__=='__main__':main()
