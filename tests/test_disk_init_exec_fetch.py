#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual HIA acquisition caller and retained ext2 parser.

Real e2fsprogs files supply independent stat/content expectations. A separately
labelled C parser double covers impossible-normal-provider results and records
the exact request and runtime observation state at each import boundary.
"""
from __future__ import annotations
import argparse
import ctypes
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import secrets
import struct
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec-fetch tests require Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_fetch_build_support as native
import ext2_fixture_support as fixtures
MASK=(1<<64)-1
DISK,WORK,IMAGE=4194304,512,65536
DOUBLE=ROOT/'tests/fixtures/disk_init_exec_fetch_parser_double.c'
sha=native.sha
words=lambda *values:struct.pack('<'+'Q'*len(values),*(value&MASK for value in values))


def source_paths():
    result=set(native.own_source_paths())|set(native.disjoint.input_paths())|set(native.unified.prelink_input_paths())|{Path(__file__).resolve(),DOUBLE}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():result.add(path)
    return sorted(result)


def expected(prefix,stat_return,stat_reply,read_return,read_payload):
    """Independent packet/receipt model; never consumes native result bytes."""
    work=bytearray(prefix+bytes(256));image=bytearray(b'\xa5'*IMAGE)
    count=struct.unpack_from('<Q',prefix,64)[0]
    def put(offset,value):struct.pack_into('<Q',work,offset,value&MASK)
    put(256,1);put(264,5);put(272,1);put(16,5);put(64,count+1)
    work[320:361]=words(0,0,0,9)+b'/bin/init'
    work[368:409]=words(1,0,IMAGE,9)+b'/bin/init'
    work[416:416+len(stat_reply)]=stat_reply
    put(288,stat_return)
    if stat_return!=48:
        put(304,stat_return);return 3,bytes(work),bytes(image),1
    size=struct.unpack_from('<Q',work,432)[0];put(280,size);put(160,size)
    if size>IMAGE:
        put(304,-27);return 4,bytes(work),bytes(image),1
    put(264,6);put(272,2);put(16,6);put(64,count+2)
    image[:len(read_payload)]=read_payload;put(296,read_return)
    if read_return!=size:
        put(304,read_return);return 5,bytes(work),bytes(image),2
    return 0,bytes(work),bytes(image),2


def expected_trace(prefix,size,calls):
    count=struct.unpack_from('<Q',prefix,64)[0];old_size=struct.unpack_from('<Q',prefix,160)[0]
    result=bytearray(256)
    for index in range(calls):
        phase=5+index
        values=(index,DISK,41,48 if index==0 else IMAGE,phase,(count+index+1)&MASK,
                old_size if index==0 else size,phase,index+1,0 if index==0 else size)
        entry=words(*values)+words(index,0,0 if index==0 else IMAGE,9)+b'/bin/init'
        result[index*128:index*128+len(entry)]=entry
    return bytes(result)


def function(library):
    fn=getattr(library,native.EXPORT)
    fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint32
    return fn


def make_fixture(output,block_size,seed,frozen):
    output.mkdir();image=output/'active.ext2';image.write_bytes(bytes(DISK));commands=[]
    env={**os.environ,'LC_ALL':'C','MKE2FS_CONFIG':'/dev/null'}
    tools={name:fixtures.executable(name) for name in ('mke2fs','debugfs','e2fsck')}
    fixtures.command(output,'mkfs',[tools['mke2fs'],'-F','-q','-t','ext2','-b',block_size,
        '-I',128 if block_size==1024 else 256,'-N',128,'-m',0,'-O','none,filetype,sparse_super,large_file',
        '-E','lazy_itable_init=0',image,DISK//block_size],commands,env=env)
    fixtures.command(output,'mkdir-bin',[tools['debugfs'],'-w','-R','mkdir /bin',image],commands,env=env)
    assert time.monotonic_ns()>frozen
    return dict(output=output,image=image,commands=commands,env=env,tools=tools,block_size=block_size,seed=seed)


def real_cases(fixture):
    output=fixture['output'];image=fixture['image'];commands=fixture['commands'];env=fixture['env'];tools=fixture['tools']
    for index,size in enumerate((0,1,37,4095,4096,65535,65536,65537)):
        payload=hashlib.shake_256(fixture['seed']+words(fixture['block_size'],size)).digest(size)
        path=output/f'payload-{size}.bin';path.write_bytes(payload)
        if index:fixtures.command(output,f'rm-{size}',[tools['debugfs'],'-w','-R','rm /bin/init',image],commands,env=env)
        fixtures.command(output,f'write-{size}',[tools['debugfs'],'-w','-R','write '+fixtures._quote(path)+' /bin/init',image],commands,env=env)
        stat=fixtures.command(output,f'stat-{size}',[tools['debugfs'],'-R','stat /bin/init',image],commands,env=env)
        metadata=fixtures.debugfs_metadata(stat.decode(),fixture['block_size']);assert metadata[2]==size
        dumped=output/f'dump-{size}.bin'
        fixtures.command(output,f'dump-{size}',[tools['debugfs'],'-R','dump /bin/init '+fixtures._quote(dumped),image],commands,env=env)
        assert dumped.read_bytes()==payload
        fixtures.command(output,f'fsck-{size}',[tools['e2fsck'],'-fn',image],commands,env=env)
        disk=image.read_bytes();label=f'ext2-{fixture["block_size"]}-size-{size}'
        compressed=output/(label+'.ext2.xz');compressed.write_bytes(lzma.compress(disk,preset=1))
        yield dict(name=label,disk=disk,disk_snapshot=native.identity(compressed),stat_return=48,
                   stat_reply=words(*metadata),read_return=size,read_payload=payload if size<=IMAGE else b'')
    fixtures.command(output,'rm-final',[tools['debugfs'],'-w','-R','rm /bin/init',image],commands,env=env)
    disk=image.read_bytes();label=f'ext2-{fixture["block_size"]}-missing'
    compressed=output/(label+'.ext2.xz');compressed.write_bytes(lzma.compress(disk,preset=1))
    yield dict(name=label,disk=disk,disk_snapshot=native.identity(compressed),stat_return=MASK-1,
               stat_reply=b'',read_return=0,read_payload=b'')
    fixtures.command(output,'mkdir-init',[tools['debugfs'],'-w','-R','mkdir /bin/init',image],commands,env=env)
    stat=fixtures.command(output,'stat-directory',[tools['debugfs'],'-R','stat /bin/init',image],commands,env=env)
    metadata=fixtures.debugfs_metadata(stat.decode(),fixture['block_size']);disk=image.read_bytes()
    label=f'ext2-{fixture["block_size"]}-directory';compressed=output/(label+'.ext2.xz')
    compressed.write_bytes(lzma.compress(disk,preset=1))
    yield dict(name=label,disk=disk,disk_snapshot=native.identity(compressed),stat_return=48,
               stat_reply=words(*metadata),read_return=(1<<64)-21,read_payload=b'')
    corrupt=bytearray(disk);corrupt[1080:1082]=b'\x00\x00'
    label=f'ext2-{fixture["block_size"]}-bad-super-magic';compressed=output/(label+'.ext2.xz')
    compressed.write_bytes(lzma.compress(corrupt,preset=1))
    yield dict(name=label,disk=bytes(corrupt),disk_snapshot=native.identity(compressed),stat_return=(1<<64)-5,
               stat_reply=b'',read_return=0,read_payload=b'')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-exec-fetch-native-qualification.v1',status='FAIL',output=str(output),
        runtime_report=native.identity(args.runtime_report),runtime_qualified=False,guest_executions=0,
        full_linux_acceptance='HOLD',cases=[],all_source_inputs_reread=False)
    raw_report=args.runtime_report.read_bytes();original=json.loads(raw_report)['native']
    if original['schema']==native.SCHEMA:original=original['preserved_usercopy_runtime_native']
    source_inputs={str(path.relative_to(ROOT)):native.identity(path) for path in source_paths()}
    for name,receipt in source_inputs.items():
        dest=output/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True)
        data=(ROOT/name).read_bytes();assert sha(data)==receipt['sha256'];dest.write_bytes(data)
    tools={name:native.identity(fixtures.executable(name)) for name in ('cc','ld','mke2fs','debugfs','e2fsck')}
    tools['python']=native.identity(Path(sys.executable).resolve())
    report.update(source_inputs=source_inputs,tools=tools)
    stream=None
    try:
        built=native.build_coordinator(output/'native',args,original)
        report.update(native_report=native.identity(output/'native/report.json'),native=built)
        double_path=output/'parser-double.so';row=built['native']
        with native.sealed_objects([row['path']],[row['object_sha256']]) as sealed:
            native._run(output,'link-parser-double',[tools['cc']['path'],'-shared','-fPIC','-O2','-Werror','-Wall','-Wextra',
                '-Wl,-z,noexecstack','-o',double_path,DOUBLE,*sealed['paths']],pass_fds=sealed['descriptors'])
            native.verify_originals([row['path']],sealed['payloads'])
        double_id=native.identity(double_path)
        real=ctypes.CDLL(built['shared_library']['path']);double=ctypes.CDLL(str(double_path))
        real_fn,double_fn=function(real),function(double)
        double.fetch_double_configure.argtypes=[ctypes.c_void_p,ctypes.c_void_p];double.fetch_double_configure.restype=None
        double.fetch_double_calls.restype=ctypes.c_uint64
        double.fetch_double_trace.restype=ctypes.c_void_p
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        frozen=time.monotonic_ns();report.update(frozen_monotonic_ns=frozen,seed=native.identity(output/'seed.bin'),
            parser_double=double_id,real_parser_object=built['retained_parser']['object'])
        stream=gzip.GzipFile(filename=str(output/'native-observations.bin.gz'),mode='wb',mtime=0)
        base_disk=bytes(DISK);disk_buffer=ctypes.create_string_buffer(base_disk,DISK)
        total_bytes=0;real_count=0;double_count=0

        def run(name,fn,disk,expected_result,expected_work,expected_image,*,prefix=None,work=None,lengths=None,config=None,trace=None,extra=None):
            nonlocal total_bytes,real_count,double_count
            assert len(disk)==DISK
            ctypes.memmove(disk_buffer,disk,DISK)
            prefix=hashlib.shake_256(seed+name.encode()).digest(256) if prefix is None else prefix
            before_work=prefix+bytes(256) if work is None else work
            context=ctypes.create_string_buffer(before_work,WORK);image=ctypes.create_string_buffer(b'\xa5'*IMAGE,IMAGE)
            if config is not None:
                values=(ctypes.c_uint64*5)(*config);double.fetch_double_configure(values,context)
            sizes=lengths or (DISK,WORK,IMAGE)
            result=int(fn(disk_buffer,sizes[0],context,sizes[1],image,sizes[2]))
            observed_work=context.raw;observed_image=image.raw;observed_disk=disk_buffer.raw
            observed_trace=ctypes.string_at(double.fetch_double_trace(),256) if config is not None else b''
            assert result==expected_result,(name,'result',result,expected_result)
            assert observed_work==expected_work,(name,'complete context',next((i for i,(a,b) in enumerate(zip(observed_work,expected_work)) if a!=b),None))
            assert observed_image==expected_image,(name,'complete image')
            assert observed_disk==disk,(name,'complete readonly disk')
            if trace is not None:
                assert observed_trace==trace,(name,'import observations')
                assert double.fetch_double_calls()==sum(trace[i*128:i*128+128]!=bytes(128) for i in range(2))
            index=len(report['cases']);payload=words(index,result,WORK,IMAGE,len(observed_trace),DISK)+observed_work+observed_image+observed_trace
            stream.write(payload)
            row=dict(index=index,name=name,status='PASS',provider='controlled-C-double' if config is not None else 'retained-native-HIA-parser',
                result=result,root_lengths=list(sizes),complete_root_bytes_compared=DISK+WORK+IMAGE,
                disk_sha256=sha(disk),context_before_sha256=sha(before_work),context_after_sha256=sha(observed_work),
                image_after_sha256=sha(observed_image),observation_sha256=sha(payload),observation_bytes=len(payload),
                import_trace_sha256=sha(observed_trace),input_prefix_hex=prefix.hex())
            if extra:row.update(extra)
            report['cases'].append(row);total_bytes+=DISK+WORK+IMAGE
            if config is None:real_count+=1
            else:double_count+=1

        # Complete public shape and every private-work byte refusal. The C
        # double must observe no imported call, and every byte is preserved.
        for root_index,required in enumerate((DISK,WORK,IMAGE)):
            for value in (0,1,required-1,required+1,MASK):
                name=f'shape-{root_index}-{value}';prefix=hashlib.shake_256(seed+name.encode()).digest(256)
                lengths=[DISK,WORK,IMAGE];lengths[root_index]=value
                run(name,double_fn,base_disk,1,prefix+bytes(256),b'\xa5'*IMAGE,prefix=prefix,lengths=lengths,
                    config=(48,0,0,48,0),trace=bytes(256))
        for offset in range(256,512):
            name=f'busy-byte-{offset}';prefix=hashlib.shake_256(seed+name.encode()).digest(256)
            work=bytearray(prefix+bytes(256));work[offset]=1+(offset%255)
            run(name,double_fn,base_disk,2,bytes(work),b'\xa5'*IMAGE,prefix=prefix,work=bytes(work),
                config=(48,0,0,48,0),trace=bytes(256))
        configurations=[]
        for result in (0,1,47,49,MASK,(1<<63),(1<<64)-5):
            configurations.append((f'stat-result-{result}',(result,37,37,48,37)))
        for size in (0,1,37,65535,65536,65537,(1<<63),MASK):
            configurations.append((f'stat-size-{size}',(48,size,min(size,IMAGE),48,min(size,IMAGE))))
        for result in (0,1,36,37,38,(1<<32)+37,(1<<63),MASK):
            configurations.append((f'read-result-{result}',(48,37,result,48,37)))
        configurations.extend((('stat-partial-error',(MASK-4,37,0,17,0)),
            ('read-partial-error',(48,37,MASK-4,48,13)),('zero-stat-short-publication',(48,0,0,0,0))))
        for name,config in configurations:
            prefix=bytearray(hashlib.shake_256(seed+name.encode()).digest(256))
            struct.pack_into('<Q',prefix,64,MASK if len(report['cases'])%2 else MASK-1)
            prefix=bytes(prefix);stat_return,size,read_return,stat_written,read_written=config
            stat_reply=words(17,0o100644,size,4096,2,1)[:stat_written]
            payload=bytes((i*37+11)&255 for i in range(read_written))
            status,wanted_work,wanted_image,calls=expected(prefix,stat_return,stat_reply,read_return,payload)
            effective_size=struct.unpack_from('<Q',wanted_work,280)[0]
            run(name,double_fn,base_disk,status,wanted_work,wanted_image,prefix=prefix,config=config,
                trace=expected_trace(prefix,effective_size,calls),extra=dict(configuration=list(config)))
        for block_size in (1024,4096):
            fixture=make_fixture(output/f'ext2-{block_size}',block_size,seed,frozen)
            for case in real_cases(fixture):
                prefix=hashlib.shake_256(seed+case['name'].encode()).digest(256)
                status,wanted_work,wanted_image,calls=expected(prefix,case['stat_return'],case['stat_reply'],case['read_return'],case['read_payload'])
                run(case['name'],real_fn,case['disk'],status,wanted_work,wanted_image,prefix=prefix,
                    extra=dict(disk_snapshot=case['disk_snapshot'],expected_stat_return=case['stat_return'],
                        independent_stat_reply_hex=case['stat_reply'].hex(),expected_read_return=case['read_return'],
                        expected_read_sha256=sha(case['read_payload']),expected_parser_calls=calls))
        stream.close();stream=None
        native.verify_coordinator(built,original)
        assert native.identity(args.runtime_report)==report['runtime_report'] and args.runtime_report.read_bytes()==raw_report
        assert native.identity(double_path)==double_id
        for name,receipt in source_inputs.items():
            assert native.identity(ROOT/name)==receipt
            assert sha((output/'inputs'/name).read_bytes())==receipt['sha256']
        for receipt in tools.values():assert native.identity(receipt['path'])==receipt
        report.update(status='PASS',all_source_inputs_reread=True,total_cases=len(report['cases']),
            real_parser_cases=real_count,controlled_parser_cases=double_count,
            complete_root_bytes_compared=total_bytes,actual_native_caller_object_unchanged=True,
            original_parser_body_and_object_unchanged=True,source_qualification_gates_unchanged=True,
            observations=native.identity(output/'native-observations.bin.gz'),
            scope='bounded init-file acquisition; controlled double results are separate from real ext2 parser cases')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),all_source_inputs_reread=False);raise
    finally:
        if stream is not None:stream.close()
        native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','total_cases','real_parser_cases','controlled_parser_cases','complete_root_bytes_compared')}))


if __name__=='__main__':main()
