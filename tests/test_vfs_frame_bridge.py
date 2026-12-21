#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the actual runtime's ordinary HIA frame bridge against VFS models.

This is a resident host component test. Actual privilege transitions and disk
execution belong to the separate disk-init QMP campaign.
"""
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
    raise SystemExit('Native frame qualification requires Python assertions')

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import ext2_vfs_host_support as host
import usercopy_syscall_support as raw
import vfs_unified_dispatch_support as model_api
from test_ext2_vfs_bridge import Buffer,sequence
from disk_init_process_host_support import qualify_process
from disk_init_fstat_support import qualify_frame_fstat
from disk_init_path_stat_support import qualify_frame_path_stat
from disk_init_newfstatat_support import qualify_frame_newfstatat
from disk_init_getcwd_support import qualify_frame_getcwd

MASK=(1<<64)-1
CONTEXT_BYTES=13712
PROCESS_AT=13680
IDENTITIES={39:1,186:1,110:0,102:0,104:0,107:0,108:0}
sha,identity=runtime.sha,runtime.identity


def words(*values):
    return struct.pack('<'+'Q'*len(values),*(value&MASK for value in values))


def captured(registers):
    rip,rsp=0x40000180,0x40002f80
    registers=dict(registers,rcx=rip,r11=0x202,rsp=rsp)
    return (words(*(registers[name] for name in raw.RAW_ORDER),rip,0x43,0x202,rsp,0x3b),
            words(*(registers[name] for name in raw.SAVED_ORDER)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    built=runtime.verify_runtime(args.runtime_report.resolve())
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.vfs-frame-bridge-host.v1',status='FAIL',
        runtime_report=identity(args.runtime_report.resolve()),full_linux_acceptance='HOLD',
        runtime_qualified=False,actual_cpl3_entries=0,ordinary_calls=0,shape_refusals=0,
        frame_refusals=0,identity_calls=0,exit_calls=0,cleanup_refusals=0,
        stopped_refusals=0,complete_root_bytes_compared=0,results=[])
    save=lambda:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    try:
        paths={Path(__file__).resolve()}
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
        library=C.CDLL(graph['linked']['path'])
        function=library.native_vfs_frame_bridge
        function.argtypes=[C.c_void_p,C.c_size_t]*3
        function.restype=C.c_uint32
        image=Path(graph['linked']['path']).read_bytes();parsed=runtime.elf(image)
        load=C.cast(function,C.c_void_p).value-parsed['symbols']['native_vfs_frame_bridge']['value']
        text=parsed['sections']['.text']
        assert C.string_at(load+text['address'],text['size'])==text['data']
        rng=random.Random(0x4652414d45)
        trace=gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8')
        def execute(label,frame_bytes,user_bytes,context_bytes,expected_status,expected,
                    lengths=(160,4096,CONTEXT_BYTES)):
            frame,user,context=map(Buffer,(frame_bytes,user_bytes,context_bytes))
            status=int(function(frame.pointer,lengths[0],user.pointer,lengths[1],context.pointer,lengths[2]))
            actual=tuple(value.payload() for value in (frame,user,context))
            assert status==expected_status,(label,status,expected_status)
            assert actual==expected,(label,'complete frame/user/context mismatch')
            trace.write(json.dumps(dict(label=label,status=status,lengths=list(lengths),
                before=[value.hex() for value in (frame_bytes,user_bytes,context_bytes)],
                after=[value.hex() for value in actual]),sort_keys=True)+'\n')
            report['results'].append(dict(label=label,status=status,after_sha256=[sha(value) for value in actual]))
            report['complete_root_bytes_compared']+=sum(map(len,actual))
            return actual
        for variant in ('populated','empty-first'):
            alpha=rng.randbytes(2399) if variant=='populated' else b''
            beta=rng.randbytes(3073)
            model=host.imported_model(alpha,beta)
            state=host.canonical(model)
            context=host.namespace()+b'\xa3'*224+b'\xc6'*4192+state+b'\x5b'*128+b'\x8d'*16+bytes(32)
            for label,nr,rdi,rsi,rdx,r10 in sequence():
                if label=='unsupported':nr=9999
                registers={name:rng.getrandbits(64) for name in raw.SAVED_ORDER}
                registers.update(rax=nr,rdi=rdi,rsi=rsi,rdx=rdx,r10=r10)
                frame,saved=captured(registers)
                user=bytearray(rng.randbytes(4096));user[32:40]=b'alpha\0\0\0';user[64:72]=b'beta\0\0\0\0'
                user=bytes(user)
                request=saved+host.namespace()
                value,packet,arena,state=model_api.model_result(model,request,user+context[4416:4512],state)
                expected_context=host.namespace()+packet+arena+state+saved+words(1,value)+bytes(32)
                expected_frame=frame[:112]+words(value)+frame[120:]
                actual=execute(variant+':'+label,frame,user,context,0,
                    (expected_frame,arena[:4096],expected_context))
                context=actual[2];report['ordinary_calls']+=1
                # Interleave process queries with real VFS cursor mutations.
                identity_nr=tuple(IDENTITIES)[report['ordinary_calls']%len(IDENTITIES)]
                identity_value=IDENTITIES[identity_nr]
                registers.update(rax=(rng.getrandbits(32)<<32)|identity_nr)
                identity_frame,identity_saved=captured(registers)
                identity_expected=(identity_frame[:112]+words(identity_value)+identity_frame[120:],
                    actual[1],context[:13536]+identity_saved+words(1,identity_value)+bytes(32))
                actual=execute(variant+':identity-after-'+label,identity_frame,actual[1],context,0,identity_expected)
                context=actual[2];report['identity_calls']+=1
        frame,_=captured(dict(raw.SEEDS,rax=39,rdi=0,rsi=0,rdx=0,r10=0))
        user=rng.randbytes(4096)
        context=host.namespace()+rng.randbytes(224+4192)+host.canonical(host.imported_model(b'alpha',b'beta'))+rng.randbytes(144)+bytes(32)
        for root in range(3):
            for delta in (-1,1):
                lengths=[160,4096,CONTEXT_BYTES];lengths[root]+=delta
                execute(f'shape-{root}-{delta:+}',frame,user,context,1,(frame,user,context),tuple(lengths))
                report['shape_refusals']+=1
        # Invalid captures return before touching user or VFS bytes. Only the
        # private adapter-request scratch is reset, matching the old sequence.
        variations=(('cs',128,0x18,3),('ss',152,0x10,3),
            ('rip-low',120,0,4),('rsp-low',144,0,4),('rip-high',120,1<<47,4),
            ('rsp-high',144,1<<47,4),('flags-required',136,2,5),
            ('flags-reserved',136,0x80000202,5),('rcx-binding',96,0,6),('r11-binding',32,0,6))
        for nr in (5,39,60,231):
            for label,offset,value,status in variations:
                bad=bytearray(frame);struct.pack_into('<Q',bad,112,nr);struct.pack_into('<Q',bad,offset,value)
                expected_context=context[:13664]+bytes(48)
                execute(f'frame-{nr}-'+label,bytes(bad),user,context,status,(bytes(bad),user,expected_context))
                report['frame_refusals']+=1
        qualify_process(execute,rng,report,captured)
        qualify_frame_fstat(execute,rng,report,captured)
        qualify_frame_path_stat(execute,rng,report,captured)
        qualify_frame_newfstatat(execute,rng,report,captured)
        qualify_frame_getcwd(execute,rng,report,captured)
        trace.close()
        assert C.string_at(load+text['address'],text['size'])==text['data']
        runtime.verify_runtime(args.runtime_report.resolve())
        for name,row in sources.items():
            assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_graph=graph['linked'],native_frame_bridge=built['native']['frame_bridge'],
            loaded_native_text_unchanged=True,complete_frame_user_context_and_canaries_compared=True,
            all_host_oracle_sources_reread=True,
            trace=identity(output/'calls.jsonl.gz'),source=identity(Path(__file__).resolve()))
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    print(json.dumps({name:report[name] for name in
        ('status','ordinary_calls','identity_calls','fstat_calls','path_stat_calls','newfstatat_calls','exit_calls','cleanup_refusals',
         'stopped_refusals','shape_refusals','frame_refusals','complete_root_bytes_compared')}))


if __name__=='__main__':main()
