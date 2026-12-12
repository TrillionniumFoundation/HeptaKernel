#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the active native init stack, its refusals and compiled controls."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native init stack qualification requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
from test_ext2_vfs_bridge import Buffer
from test_vfs_exec_vectors_native import stack_model as legacy_stack_model
from test_x86_virtio_blk_legacy import command

SYMBOL='native_disk_exec_stack'
DEFAULT=(0x40002000,0x40000180,0x40000040,56,2)
sha,identity=runtime.sha,runtime.identity


def words(*values):
    return struct.pack('<'+'Q'*len(values),*values)


def expected_page(request,page):
    base,entry,phdr,phent,phnum=struct.unpack('<5Q',request)
    result=bytearray(4096)
    vector=[1,base+4032,0,0,3,phdr,4,phent,5,phnum,6,4096,9,entry,0,0]
    result[3904:4032]=words(*vector)
    result[4032:]=b'/bin/init\0'+bytes(54)
    return bytes(result),words(base+3904,192)


def load_function(path):
    library=C.CDLL(str(path));function=getattr(library,SYMBOL)
    function.argtypes=[C.c_void_p,C.c_size_t]*3
    function.restype=C.c_uint32
    return library,function


def invoke(function,payloads,lengths=None):
    roots=[Buffer(data) for data in payloads]
    sizes=tuple(map(len,payloads)) if lengths is None else lengths
    ranges=sorted((C.addressof(root.owner),C.addressof(root.owner)+len(root.owner.raw)) for root in roots)
    assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
    args=[value for root,size in zip(roots,sizes) for value in (root.pointer,size)]
    status=int(function(*args))
    return status,tuple(root.payload() for root in roots),ranges


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    built=runtime.verify_runtime(args.runtime_report.resolve())
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-start-stack-host.v2',status='FAIL',
        runtime_report=identity(args.runtime_report.resolve()),full_linux_acceptance='HOLD',
        runtime_qualified=False,actual_cpl3_entries=0,native_calls=0,accepted_calls=0,
        value_refusals=0,shape_refusals=0,compiled_controls=0,complete_root_bytes_compared=0,cases=[])
    save=lambda:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    try:
        paths=set(runtime.source_paths())|{Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
        sources={str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        report['source_inputs']=sources
        graph=built['native']['ordinary_graph']
        library_path=Path(graph['linked']['path'])
        library,function=load_function(library_path)
        parsed=runtime.elf(library_path.read_bytes())
        load=C.cast(function,C.c_void_p).value-parsed['symbols'][SYMBOL]['value']
        text=parsed['sections']['.text']
        assert C.string_at(load+text['address'],text['size'])==text['data']
        rng=random.Random(0x4152475630)
        page=bytes(rng.randrange(1,256) for _ in range(4096));receipt=rng.randbytes(16)
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8') as trace:
            def execute(label,request,expected_status,lengths=None):
                before=(request,page,receipt)
                wanted_page,wanted_receipt=expected_page(request,page) if expected_status==0 else (page,receipt)
                expected=(request,wanted_page,wanted_receipt)
                status,observed,ranges=invoke(function,before,lengths)
                assert status==expected_status,(label,status,expected_status)
                assert observed==expected,(label,'complete request/page/receipt mismatch')
                row=dict(label=label,status=status,root_lengths=list(map(len,before)) if lengths is None else list(lengths),
                    input_sha256=[sha(value) for value in before],output_sha256=[sha(value) for value in observed])
                trace.write(json.dumps(dict(row,before_hex=[value.hex() for value in before],
                    after_hex=[value.hex() for value in observed],allocation_ranges=ranges),sort_keys=True)+'\n')
                report['cases'].append(row);report['native_calls']+=1
                report['accepted_calls']+=int(status==0)
                report['complete_root_bytes_compared']+=sum(map(len,observed))
                return observed
            base=DEFAULT[0]
            accepted=[DEFAULT,(4096,8192,12288,56,1),
                ((1<<47)-4096,4096,8192,56,128),
                (base,DEFAULT[1],base-112,56,2),
                (base,DEFAULT[1],base-7168,56,128),
                (base,DEFAULT[1],base+4096,56,2),
                (base,4096,(1<<47)-8192,56,128)]
            for index,values in enumerate(accepted):
                observed=execute(f'accepted-boundary-{index}',words(*values),0)
                assert struct.unpack('<2Q',observed[2])[0]&15==0
            for index in range(16):
                values=(rng.randrange(2,0x10000)*4096,0x40000180+rng.randrange(512),
                    0x40000040,56,rng.randrange(1,129))
                execute(f'accepted-random-{index}',words(*values),0)
            legacy_request=words(0x601000,0x4000b0,0x400040,56,2)
            legacy=execute('existing-single-short-argv-model',legacy_request,0)
            legacy_rsp,legacy_page=legacy_stack_model([b'/bin/init'],[])
            assert legacy[1]==legacy_page
            assert legacy[2]==words(legacy_rsp,192)
            report['legacy_vector_model_compared']=True
            invalid=(
                (0,(0,1,4095,4097,1<<47,(1<<64)-4096)),
                (1,(0,4095,1<<47,base,base+4095)),
                (2,(0,4095,(1<<47)-8192+1,(1<<64)-1,base-111,base+4095)),
                (3,(0,55,57)),
                (4,(0,129,(1<<64)-1)),
            )
            for field,values in invalid:
                for value in values:
                    candidate=list(DEFAULT);candidate[field]=value
                    execute(f'field-{field}-{value}',words(*candidate),3)
                    report['value_refusals']+=1
            request=words(*DEFAULT)
            for size in (0,1,39,41):
                shaped=(request+bytes(41))[:size]
                execute(f'request-size-{size}',shaped,1)
                report['shape_refusals']+=1
            for root,sizes in ((1,(0,4095,4097)),(2,(0,15,17))):
                for size in sizes:
                    lengths=[40,4096,16];lengths[root]=size
                    execute(f'root-{root}-size-{size}',request,2,tuple(lengths))
                    report['shape_refusals']+=1
            execute('request-shape-before-other-shapes',request,1,(39,4095,15))
            report['shape_refusals']+=1
        assert (report['native_calls'],report['accepted_calls'],
                report['value_refusals'],report['shape_refusals'])==(58,24,23,11)
        # Compile well-typed wrong publishers and require semantic detection.
        source=runtime.native.STACK_SOURCE.read_bytes()
        controls=[
            ('missing-initialization',b'  clear_end:usize = const() {"value":4096}',b'  clear_end:usize = const() {"value":0}'),
            ('short-initialization',b'  clear_end:usize = const() {"value":4096}',b'  clear_end:usize = const() {"value":3903}'),
            ('nonzero-initialization',b'  clear_zero:u8 = const() {"value":0}',b'  clear_zero:u8 = const() {"value":1}'),
            ('argc',b'  w_one:u64 = const() {"value":1}',b'  w_one:u64 = const() {"value":0}'),
            ('argv-pointer',b'  w_strings:u64 = const() {"value":4032}',b'  w_strings:u64 = const() {"value":4024}'),
            ('nul-terminator',b'  w_path_tail:u64 = const() {"value":116}',b'  w_path_tail:u64 = const() {"value":372}'),
        ]
        compiler=Path(built['native']['compiler_identities']['views']['path'])
        before=(words(*DEFAULT),page,receipt)
        desired_page,desired_receipt=expected_page(before[0],page)
        desired=(before[0],desired_page,desired_receipt)
        for name,old,new in controls:
            assert source.count(old)==1
            directory=output/('control-'+name);directory.mkdir()
            native=runtime.native.unified.strict.compile_twice(compiler,directory,name,source.replace(old,new,1))
            shared=directory/'control.so';commands=[]
            command(directory,'link',['ld','-shared','-z','noexecstack','-o',shared,native['path']],commands)
            control_library,control=load_function(shared)
            status,observed,ranges=invoke(control,before)
            assert status==0 and observed[0]==before[0] and observed!=desired,name
            report.setdefault('controls',[]).append(dict(name=name,detected=True,
                source_change=dict(before=old.decode(),after=new.decode()),native=native,
                shared_library=identity(shared),commands=commands,allocation_ranges=ranges,
                expected_sha256=[sha(value) for value in desired],
                observed_sha256=[sha(value) for value in observed]))
            report['compiled_controls']+=1
        assert report['compiled_controls']==6
        assert C.string_at(load+text['address'],text['size'])==text['data']
        runtime.verify_runtime(args.runtime_report.resolve())
        for name,row in sources.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_init_stack=built['native']['init_stack']['native'],
            native_graph=graph['linked'],trace=identity(output/'calls.jsonl.gz'),
            complete_request_page_receipt_and_canaries_compared=True,
            initialized_page_bytes=4096,zeroed_prefix_bytes=3904,
            initialization_after_admission=True,
            refused_dirty_page_and_receipt_unchanged=True,
            original_admission_and_legacy_layout_retained=True,
            loaded_native_text_unchanged=True,all_inputs_reread=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps({name:report[name] for name in ('status','native_calls','accepted_calls',
        'value_refusals','shape_refusals','compiled_controls','complete_root_bytes_compared')}))


if __name__=='__main__':main()
