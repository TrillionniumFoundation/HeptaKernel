#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native ELF header metadata publication over the retained admission."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import secrets
import shutil
import struct
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_vfs_disk_exec_build_support as build
import bootstrap_hia_link_views as views
import test_elf64_load_segments as admission_oracle

SYMBOL='elf64_load_metadata'


class Root:
    """Retain actual resident addresses and complete guard bytes in the trace."""
    def __init__(self,payload):
        self.length=len(payload)
        self.before=b'\x6d'*32+payload+b'\xb7'*32
        self.owner=C.create_string_buffer(self.before,len(self.before))
        self.allocation=C.addressof(self.owner)
        self.address=self.allocation+32

    def observed(self):
        raw=self.owner.raw
        assert raw[:32]==self.before[:32] and raw[-32:]==self.before[-32:]
        return dict(allocation_address=self.allocation,payload_address=self.address,
                    payload_bytes=self.length,allocation_bytes=len(raw),
                    before_hex=self.before.hex(),after_hex=raw.hex())

    def payload(self):
        return self.owner.raw[32:-32]


def authored_image(base,count,phoff,entry_delta,kind):
    """Create ordinary static ELF bytes independently of HIA decoding."""
    image=bytearray(secrets.token_bytes((count-1)*4096+2048))
    image[:64]=bytes(64)
    image[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',image,16,kind,62,1,base+entry_delta,
                     phoff,0,0,64,56,count,0,0,0)
    for index in range(count):
        struct.pack_into('<IIQQQQQQ',image,phoff+index*56,1,5 if index==0 else 6,
                         index*4096,base+index*8192,base+index*8192,
                         2048 if index==0 else 128,4096,4096)
    assert admission_oracle.reference(bytes(image))==0
    return bytes(image)


def cases():
    rows=[]
    for index,base in enumerate((0x1000,0x40000000,0x100000000,0x7fffffffa000)):
        for count in (1,2,3):
            payload=authored_image(base,count,64 if count%2 else 128,
                                   512+index*16,2 if index%2==0 else 3)
            rows.append((f'accepted-{index}-{count}',payload,32,(0,1,64,4096)[index]))
    valid=rows[4][1]
    for name,image in (
        ('empty-file',b''),('short-header',valid[:63]),
        ('bad-magic',b'\0'+valid[1:]),
        ('unsupported-class',valid[:4]+b'\x01'+valid[5:]),
        ('unsupported-machine',valid[:18]+struct.pack('<H',183)+valid[20:]),
        ('empty-program-table',valid[:56]+bytes(2)+valid[58:]),
    ):
        assert admission_oracle.reference(image)!=0
        rows.append((name,image,32,64))
    for length in (0,1,31,33,64):
        rows.append((f'reply-length-{length}',valid,length,64))
    rows.append(('reply-shape-before-empty-file',b'',31,64))
    assert len(rows)==24
    return rows


def invoke(function,label,image,reply_length,scratch_length):
    reply=secrets.token_bytes(reply_length)
    scratch=secrets.token_bytes(scratch_length)
    roots=[Root(data) for data in (image,reply,scratch)]
    ranges=sorted((r.allocation,r.allocation+len(r.before)) for r in roots)
    assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
    expected=32 if reply_length!=32 else admission_oracle.reference(image)
    wanted=reply
    if expected==0:
        entry,phoff=struct.unpack_from('<QQ',image,24)
        phent,phnum=struct.unpack_from('<HH',image,54)
        wanted=struct.pack('<4Q',entry,phoff,phent,phnum)
    arguments=[value for root in roots for value in (root.address,root.length)]
    actual=int(function(*arguments))
    assert actual==expected,(label,actual,expected)
    assert roots[0].payload()==image and roots[1].payload()==wanted and roots[2].payload()==scratch
    row=dict(label=label,arguments=arguments,expected=expected,actual=actual,
             expected_reply_hex=wanted.hex(),roots={name:root.observed()
             for name,root in zip(('image','reply','scratch'),roots)},
             physical_allocation_ranges=ranges,roots_physically_disjoint=True,
             unchanged_input=True,unchanged_scratch=True,
             failure_reply_unchanged=actual!=0 and wanted==reply,
             successful_metadata=struct.unpack('<4Q',wanted) if actual==0 else None)
    return row


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir',type=Path,required=True)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.native-elf64-load-metadata.v1',status='FAIL',
        full_linux_acceptance='HOLD',cpl3_qualified=False,disk_qualified=False,
        native_calls=0,accepted_calls=0,elf_refusals=0,reply_shape_refusals=0,
        complete_raw_roots_and_guard_bytes_retained=True,case_results=[])
    save=lambda:build.write_json(output/'report.json',report)
    try:
        abi=build.load_abi()
        paths=set(build.source_paths())|{Path(__file__).resolve(),Path(admission_oracle.__file__).resolve()}
        inputs={str(path):build.identity(path) for path in sorted(paths)}
        for index,(path,row) in enumerate(inputs.items()):
            original=Path(path)
            relative=original.relative_to(ROOT) if original.is_relative_to(ROOT) else Path('external')/str(index)/original.name
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            data=original.read_bytes();assert build.sha(data)==row['sha256'];target.write_bytes(data)
        compiler_dir=args.compiler_dir.resolve();core=args.core_compiler.resolve()
        qualification=views.validate_compiler(compiler_dir)
        compiler=compiler_dir/'compiler-rebuilt-2'
        core_lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert build.sha(core.read_bytes())==core_lock['compiler_sha256']
        tools={'python':Path(sys.executable).resolve(),'core':core,'views':compiler,
               **{name:Path(shutil.which(name)).resolve() for name in ('ld','nm')}}
        tool_ids={name:build.identity(path) for name,path in tools.items()}
        native_dir=output/'native';native_dir.mkdir()
        native=build.unified.strict.compile_twice(compiler,native_dir,'metadata',
                         build.PROVIDERS['load'].read_bytes())
        gate=output/'admission';gate.mkdir()
        admitted=build.unified.admit_and_link(core,gate,[Path(native['path'])],
                     exported=SYMBOL,expected_object_sha256=[native['object_sha256']])
        assert (admitted['prelink']['objects'],admitted['prelink']['records'],
                admitted['prelink']['relocations'])==(1,1,0)
        library_path=Path(admitted['linked']['path']);library=C.CDLL(str(library_path))
        function=getattr(library,SYMBOL)
        function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint32
        parsed=build.object_elf(library_path.read_bytes())
        native_object=build.object_elf(Path(native['path']).read_bytes())
        text=parsed['sections']['.text']
        assert text['data']==native_object['sections']['.text']['data']
        base=C.cast(function,C.c_void_p).value-parsed['symbols'][SYMBOL]['value']
        loaded=lambda:C.string_at(base+text['address'],text['size'])
        assert loaded()==text['data']
        frozen=time.monotonic_ns()
        report.update(abi=abi,source_inputs=inputs,tools=tool_ids,qualification=qualification,
            native=native,admission=admitted,shared_library=build.identity(library_path),
            loaded_text=dict(address=base+text['address'],bytes=text['size'],sha256=build.sha(loaded())),
            native_frozen_monotonic_ns=frozen)
        save()
        assert time.monotonic_ns()>frozen
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8') as trace:
            for label,image,reply_length,scratch_length in cases():
                row=invoke(function,label,image,reply_length,scratch_length)
                trace.write(json.dumps(row,sort_keys=True)+'\n');trace.flush()
                report['native_calls']+=1
                if row['actual']==0:report['accepted_calls']+=1
                elif row['actual']==32:report['reply_shape_refusals']+=1
                else:report['elf_refusals']+=1
                report['case_results'].append(dict(label=label,result=row['actual'],
                    image_bytes=len(image),reply_bytes=reply_length,scratch_bytes=scratch_length))
        assert (report['native_calls'],report['accepted_calls'],report['elf_refusals'],
                report['reply_shape_refusals'])==(24,12,6,6)
        assert loaded()==text['data']
        assert build.identity(library_path)==report['shared_library']
        assert {name:build.identity(path) for name,path in tools.items()}==tool_ids
        assert views.validate_compiler(compiler_dir)==qualification and build.load_abi()==abi
        assert {str(path):build.identity(path) for path in sorted(paths)}==inputs
        report.update(status='PASS',runtime_qualified=True,all_sources_reread=True,
            all_tools_reread=True,complete_loaded_text_unchanged=True,
            exact_metadata_bytes=report['accepted_calls']*32,
            trace=build.identity(output/'calls.jsonl.gz'),
            limitations=['resident nonaliasing caller roots','no virtual mappings or process replacement',
                         'file offset metadata does not itself prove an AT_PHDR virtual address'])
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:save()
    print(json.dumps({key:report[key] for key in ('status','native_calls','accepted_calls',
          'elf_refusals','reply_shape_refusals','exact_metadata_bytes')}),flush=True)


if __name__=='__main__':
    main()
