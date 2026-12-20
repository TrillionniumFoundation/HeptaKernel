#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the exact current callback dispatch transport on guarded host roots."""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback dispatch transport requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_build_support as native
import disk_init_callback_dispatch_transport_binding as transport
import test_disk_init_callback_finish_transport as legacy
from hia_object_snapshot import sealed_objects,verify_originals
MASK=(1<<64)-1
GUARD=b'\xa7'*32
BRIDGES=tuple((upper<<32)|low for upper in (0,1,0x80000000,0xffffffff)
              for low in (0,1,16,17,0xffffffff))
COUNTS=(0,1,MASK-1,MASK)
RESULTS=(0,1,1<<63,MASK)
PROVIDER_RESULTS=(0,1,16,17,1<<32,(1<<32)|16,(0xffffffff<<32)|16,MASK-21)
DOUBLE=ROOT/'tests/fixtures/disk_init_callback_dispatch_double.c'


def fixture_source():
    production=runtime.BOOT.read_text()
    suffix=production[production.index('bridge_call_return:'):production.index('/* The sole process has terminated.')]
    assert suffix.count('call native_disk_init_callback_dispatch')==1
    assert 'call native_disk_init_callback_finish' not in suffix
    raw=legacy.fixture_source().decode();old=legacy.LEGACY_SUFFIX.read_text()
    assert raw.count(old)==1
    return raw.replace(old,suffix).replace('callback_finish_transport_invoke','callback_dispatch_transport_invoke').encode()


def expected(before,frame,address,bridge,configuration):
    after=bytearray(before);low=bridge&0xffffffff
    if low==16:return after,16,False,True,False
    if low:return after,bridge,True,False,False
    if configuration is None:
        struct.pack_into('<Q',after,16,11)
        struct.pack_into('<Q',after,40,(struct.unpack_from('<Q',before,40)[0]+1)&MASK)
        after[112:120]=frame[112:120]
        struct.pack_into('<Q',after,200,address)
        status=0
    else:
        status,payload,write=configuration
        if write:struct.pack_into('<Q',after,504,payload)
        if status==16:status=MASK-70
    return after,address if status==0 else status,status!=0,False,True


def command(output,name,args,commands,**options):
    args=list(map(str,args));result=subprocess.run(args,capture_output=True,timeout=60,**options)
    (output/(name+'.stdout')).write_bytes(result.stdout)
    (output/(name+'.stderr')).write_bytes(result.stderr)
    commands.append(args)
    assert result.returncode==0,result.stderr.decode(errors='replace')


def link(output,name,observer,caller,provider,commands):
    path=output/(name+'.so');paths=[observer,Path(caller),Path(provider)]
    hashes=[native.sha(p.read_bytes()) for p in paths]
    with sealed_objects(paths,hashes) as sealed:
        command(output,name+'-link',['ld','-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
                '-o',path,*sealed['paths']],commands,pass_fds=sealed['descriptors'])
        verify_originals(paths,sealed['payloads'])
    return path


def load(path,part,original_provider):
    parsed=runtime.elf(path.read_bytes());symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    binding=transport.bind(path,path,symbols)
    rows={native.EXPORT:part['caller']}
    if original_provider:rows[native.PROVIDER]=part['providers'][native.PROVIDER]
    text=native.text_bindings(rows,path,original_provider=original_provider)
    library=C.CDLL(str(path));function=library.callback_dispatch_transport_invoke
    function.argtypes,function.restype=[C.c_void_p,C.c_uint64],C.c_uint64
    bias=C.cast(getattr(library,native.EXPORT),C.c_void_p).value-symbols[native.EXPORT]
    def reread():
        for row in text.values():
            assert native.sha(C.string_at(bias+row['text_base'],row['text_bytes']))==row['loaded_text_sha256']
    reread()
    return library,function,binding,text,reread


def replay(rows):
    counts=dict(original_calls=0,controlled_calls=0,original_provider_calls=0,
                controlled_provider_calls=0,normal_returns=0,fatal_returns=0,terminal_returns=0)
    for row in rows:
        before=bytes.fromhex(row['before_runtime']);frame=bytes.fromhex(row['before_frame'])
        after,returned,fatal,exited,reached=expected(before,frame,row['frame_address'],row['bridge_status'],row['configuration'])
        assert row['after_runtime']==after.hex() and row['after_frame']==frame.hex()
        assert (row['returned'],row['fatal'],row['exited'])==(returned,fatal,exited)
        assert row['runtime_guards']==(GUARD*2).hex() and row['frame_guards']==(GUARD*2).hex()
        controlled=row['configuration'] is not None
        counts['controlled_calls' if controlled else 'original_calls']+=1
        counts['controlled_provider_calls' if controlled else 'original_provider_calls']+=int(reached)
        counts['normal_returns']+=int(not fatal and not exited)
        counts['fatal_returns']+=int(fatal);counts['terminal_returns']+=int(exited)
        if controlled:
            observed=row['provider_observation'];configuration=row['configuration']
            assert observed[0]==int(reached)
            if reached:
                assert observed[1:]==[row['frame_address'],160,row['runtime_address'],512,row['frame_address'],*configuration]
            else:assert observed==[0]*9
    return counts


def run(native_report,output):
    native_report=Path(native_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema='heptakernel.disk-init-callback-dispatch-transport.v1',status='FAIL',
        guest_executions=0,privileged_calls=0,frame_bridge_calls=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        report_raw=native_report.read_bytes();part=json.loads(report_raw);native.verify(part)
        sources={str(p.relative_to(ROOT)):native.identity(p) for p in
                 (Path(__file__).resolve(),runtime.BOOT,Path(runtime.__file__),Path(transport.__file__),
                  Path(legacy.__file__),legacy.LEGACY_SUFFIX,DOUBLE)}
        for relative,receipt in sources.items():
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes();assert native.sha(raw)==receipt['sha256'];target.write_bytes(raw)
        source=output/'transport.S';observer=output/'transport.o';source.write_bytes(fixture_source())
        commands=[]
        command(output,'assemble',['cc','-m64','-c','-fPIC','-nostdlib',source,'-o',observer],commands)
        original_path=link(output,'original',observer,part['caller']['path'],part['providers'][native.PROVIDER]['path'],commands)
        double_object=output/'provider-observer.o'
        command(output,'provider',['cc','-m64','-O2','-fPIC','-ffreestanding','-fno-stack-protector',
                '-Wall','-Wextra','-Werror','-c',DOUBLE,'-o',double_object],commands)
        controlled_path=link(output,'controlled',observer,part['caller']['path'],double_object,commands)
        original=load(original_path,part,True);controlled=load(controlled_path,part,False)
        library=controlled[0]
        library.configure.argtypes=[C.c_uint64]*3;library.configure.restype=None
        library.observations.argtypes=[];library.observations.restype=C.c_void_p
        libraries=[]
        for owner in (original,controlled):
            lib=owner[0]
            libraries.append((owner,(C.c_ubyte*576).in_dll(lib,'transport_runtime_backing'),
                (C.c_ubyte*224).in_dll(lib,'transport_frame_backing'),
                C.c_uint64.in_dll(lib,'transport_fatal'),C.c_uint64.in_dll(lib,'transport_fatal_status'),
                C.c_uint64.in_dll(lib,'transport_exit')))
        trace=[];seed=bytes.fromhex('ba09ac37e9f0c942a7c155dca0c0e1eac6fdd8858a0a66a5b7d6f608a7ba012f')
        def execute(bridge,count,result,configuration,repeat=0,previous=None):
            holder=libraries[int(configuration is not None)]
            owner,rr,fr,fatal,fatal_status,exited=holder
            frame_address=C.addressof(fr)+32;runtime_address=C.addressof(rr)+32
            dirty=hashlib.shake_256(seed+struct.pack('<QQQQ',bridge,count,result,repeat)).digest(672)
            before=bytearray(dirty[:512]);frame=bytearray(dirty[512:])
            struct.pack_into('<Q',before,40,count);struct.pack_into('<Q',frame,112,result)
            if previous is not None:before,frame=previous
            C.memmove(C.addressof(rr),GUARD+before+GUARD,576)
            C.memmove(C.addressof(fr),GUARD+frame+GUARD,224)
            fatal.value=fatal_status.value=exited.value=0
            if configuration is not None:owner[0].configure(*configuration)
            returned=owner[1](frame_address,bridge)
            wanted,wanted_return,wanted_fatal,wanted_exit,_=expected(before,frame,frame_address,bridge,configuration)
            assert returned==wanted_return and bool(fatal.value)==wanted_fatal and bool(exited.value)==wanted_exit
            if wanted_fatal:assert fatal_status.value==wanted_return
            assert bytes(rr)==GUARD+wanted+GUARD and bytes(fr)==GUARD+frame+GUARD
            observed=None if configuration is None else list(struct.unpack('<9Q',C.string_at(owner[0].observations(),72)))
            trace.append(dict(bridge_status=bridge,frame_address=frame_address,runtime_address=runtime_address,
                configuration=configuration,before_runtime=bytes(before).hex(),before_frame=bytes(frame).hex(),
                after_runtime=bytes(rr)[32:-32].hex(),after_frame=bytes(fr)[32:-32].hex(),
                runtime_guards=(bytes(rr)[:32]+bytes(rr)[-32:]).hex(),frame_guards=(bytes(fr)[:32]+bytes(fr)[-32:]).hex(),
                returned=returned,fatal=bool(fatal.value),exited=bool(exited.value),provider_observation=observed,repeat=repeat))
            return wanted,frame
        for bridge in BRIDGES:
            for count in COUNTS:
                for result_value in RESULTS:execute(bridge,count,result_value,None)
        for bridge in BRIDGES:
            for provider in PROVIDER_RESULTS:
                for write in (0,1):execute(bridge,MASK,1<<63,[provider,0xfedcba9876543210,write])
        current=None
        for repeat in range(32):current=execute(0,MASK,0x8123456789abcdef,None,repeat,current)
        counts=replay(trace)
        assert counts['original_calls']==352 and counts['controlled_calls']==320
        assert counts['original_provider_calls']==96 and counts['controlled_provider_calls']==64
        trace_path=output/'trace.json';trace_path.write_text(json.dumps(trace,sort_keys=True,indent=2)+'\n')
        assert replay(json.loads(trace_path.read_bytes()))==counts
        for owner in (original,controlled):owner[4]()
        native.verify(part)
        assert native_report.read_bytes()==report_raw and source.read_bytes()==fixture_source()
        for relative,receipt in sources.items():assert native.identity(ROOT/relative)==receipt
        result.update(status='PASS',native_entries=len(trace),**counts,
            normal_provider_effects_compared=True,full_bridge_word_and_full_terminal_comparison_qualified=True,
            provider_action_collision_refused=True,controlled_calls_not_credited_as_original_provider=True,
            callback_suffix_copied_verbatim=True,captured_frame_return_restored=True,
            complete_payload_bytes_compared=len(trace)*672,complete_guard_bytes_compared=len(trace)*128,
            source_inputs=sources,native_report=native.identity(native_report),source=native.identity(source),
            observer=native.identity(observer),original_library=native.identity(original_path),
            controlled_library=native.identity(controlled_path),controlled_provider=native.identity(double_object),
            original_native_binding=original[3],controlled_caller_binding=controlled[3],
            production_transport_binding=original[2],controlled_transport_binding=controlled[2],
            trace=native.identity(trace_path),commands=commands)
    except BaseException as error:
        result['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=run(args.native_report,args.output)
    print(json.dumps({k:result[k] for k in ('status','native_entries','original_calls','controlled_calls','guest_executions')}))
