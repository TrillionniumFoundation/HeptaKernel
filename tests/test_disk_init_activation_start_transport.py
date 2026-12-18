#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the exact activation transport with controlled IDT and TSS observers.

The genuine coordinator executes against guarded memory. The host fixture
returns at the memory-admission boundary; neither privileged terminal runs.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Activation-start transport qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_activation_start_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals

MASK=(1<<64)-1
VALUES=(0,1,22,(1<<32)-1,1<<32,(1<<32)+1,1<<63,(1<<63)+7,MASK-21,MASK-7,MASK-1,MASK)
COUNTS=((0,7),(1,MASK),((1<<32)+3,1<<63),(MASK,MASK-1))
PRIORS=((0,MASK),((1<<63)+31,(1<<32)+0x1234))
GUARD=b'\xa7'*32
DOUBLE=ROOT/'tests/fixtures/disk_init_activation_start_double.c'


def fixture_source():
    source=runtime.BOOT.read_text();first=source.index('descriptor_activate_site:')
    fragment=source[first:source.index('memory_arguments_site:',first)]
    assert fragment.count('call native_disk_init_activation_start')==1
    assert 'memory_rsp_capture_site:' in fragment and 'activation_start_guard_return:' in fragment
    assert 'call native_disk_init_idt_activate' not in fragment and 'call native_disk_init_tss_activate' not in fragment
    return ('''.text
.global activation_start_transport_invoke
.type activation_start_transport_invoke,@function
activation_start_transport_invoke:
    subq $8,%rsp
    movq %rsp,transport_entry_rsp(%rip)
'''+fragment+'''memory_arguments_site:
    movq $1,transport_admitted(%rip)
    addq $8,%rsp
    ret
.size activation_start_transport_invoke,.-activation_start_transport_invoke
    .fill 256,1,0x90
fatal_status:
    movq $1,transport_fatal(%rip)
    movq %rax,transport_fatal_status(%rip)
    addq $8,%rsp
    ret
.section .rodata,"a",@progbits
idt_ptr: .fill 10,1,0x5a
.data
.balign 16
.global transport_observation_backing,transport_runtime_backing
.global transport_entry_rsp,transport_admitted,transport_fatal,transport_fatal_status
transport_observation_backing:
    .fill 32,1,0xa7
activation_state:
    .fill 32,1,0
    .fill 32,1,0xa7
transport_runtime_backing:
    .fill 32,1,0xa7
runtime_state:
    .fill 512,1,0
    .fill 32,1,0xa7
transport_entry_rsp: .quad 0
transport_admitted: .quad 0
transport_fatal: .quad 0
transport_fatal_status: .quad 0
.section .note.GNU-stack,"",@progbits
''').encode()


def run(native_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-activation-start-transport.v1',status='FAIL',native_entries=0,
        controlled_terminal_calls=0,memory_capture_entries=0,refusal_entries=0,privileged_calls=0,
        guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        native_report=Path(native_report).resolve();report_bytes=native_report.read_bytes()
        receipt=dict(path=str(native_report),bytes=len(report_bytes),sha256=native.sha(report_bytes))
        part=json.loads(report_bytes);native.verify(part)
        sources=(Path(__file__).resolve(),runtime.BOOT,DOUBLE,ROOT/'tools/build_disk_init_runtime.py')
        source_inputs={str(path.relative_to(ROOT)):native.identity(path) for path in sources}
        tools={name:native.identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld','nm')}
        commands=[]
        def command(argv,*,pass_fds=()):
            process=subprocess.run(list(map(str,argv)),capture_output=True,timeout=60,pass_fds=pass_fds)
            index=len(commands);stdout,stderr=output/f'command-{index}.stdout',output/f'command-{index}.stderr'
            stdout.write_bytes(process.stdout);stderr.write_bytes(process.stderr)
            commands.append(dict(argv=list(map(str,argv)),returncode=process.returncode,
                stdout=native.identity(stdout),stderr=native.identity(stderr)))
            assert process.returncode==0 and not process.stderr,commands[-1]
            return process.stdout
        raw=fixture_source();source=output/'transport.S';source.write_bytes(raw)
        observer,double,library=output/'transport.o',output/'terminals.o',output/'transport.so'
        command([tools['cc']['path'],'-m64','-c','-fPIC','-nostdlib',source,'-o',observer])
        command([tools['cc']['path'],'-O2','-fPIC','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-fno-ident','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-Wall','-Wextra','-Werror',
            '-c',DOUBLE,'-o',double])
        assert not command([tools['nm']['path'],'-u',double])
        paths=[observer,double,Path(part['caller']['path'])];hashes=[native.sha(path.read_bytes()) for path in paths]
        assert hashes[-1]==part['caller']['object_sha256']
        assert not set(map(str,paths))&{row['path'] for row in part['terminals'].values()}
        with sealed_objects(paths,hashes) as sealed:
            command([tools['ld']['path'],'-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
                '-o',library,*sealed['paths']],pass_fds=sealed['descriptors'])
            verify_originals(paths,sealed['payloads'])
        assert not command([tools['nm']['path'],'-u',library])
        parsed=runtime.elf(library.read_bytes());symbols={name:row['value'] for name,row in parsed['symbols'].items()}
        binding=runtime.activation_start_binding(library,library,symbols)
        native_binding=native.contract.linked_binding(Path(part['caller']['path']).read_bytes(),library,
            imports=native.IMPORTS,exports=native.EXPORTS)
        subject=C.CDLL(str(library));entry=subject.activation_start_transport_invoke
        entry.argtypes=[];entry.restype=C.c_uint64
        subject.configure.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64];subject.configure.restype=None
        subject.observations.argtypes=[];subject.observations.restype=C.c_void_p
        observation=(C.c_ubyte*96).in_dll(subject,'transport_observation_backing')
        runtime_root=(C.c_ubyte*576).in_dll(subject,'transport_runtime_backing')
        values={name:C.c_uint64.in_dll(subject,'transport_'+name) for name in ('entry_rsp','admitted','fatal','fatal_status')}
        base=C.cast(getattr(subject,native.EXPORT),C.c_void_p).value-symbols[native.EXPORT]
        idtr=base+symbols['idt_ptr'];text=parsed['sections']['.text']
        assert idtr>0xffffffff and C.string_at(idtr,10)==b'\x5a'*10
        assert C.string_at(base+text['address'],text['size'])==text['data']
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed);traces=[]
        cases=[(0,status) for status in VALUES]+[(status,MASK) for status in VALUES[1:]]
        for counts in COUNTS:
            for priors in PRIORS:
                for idt_status,tss_status in cases:
                    before=struct.pack('<4Q',counts[0],priors[0],counts[1],priors[1])
                    before_runtime=hashlib.shake_256(seed+struct.pack('<6Q',*counts,*priors,idt_status,tss_status)).digest(512)
                    for repeat in range(2):
                        C.memmove(C.addressof(observation),GUARD+before+GUARD,96)
                        C.memmove(C.addressof(runtime_root),GUARD+before_runtime+GUARD,576)
                        for value in values.values():value.value=0
                        subject.configure(C.addressof(observation)+32,idt_status,tss_status)
                        result=entry();report['native_entries']+=1
                        words=list(struct.unpack('<4Q',before));words[0]=(words[0]+1)&MASK
                        events=[[1,idtr,*words]];words[1]=idt_status
                        if idt_status==0:
                            words[2]=(words[2]+1)&MASK;events.append([2,0x20,*words]);words[3]=tss_status
                        expected=idt_status if idt_status else tss_status
                        actual=list(struct.unpack('<50Q',C.string_at(subject.observations(),400)))
                        observed=[len(events),0]+[word for event in events for word in event]
                        observed += [0]*(50-len(observed))
                        assert result==expected and actual==observed
                        after=struct.pack('<4Q',*words);wanted_runtime=bytearray(before_runtime)
                        assert values['entry_rsp'].value%16==0 and values['entry_rsp'].value!=0
                        if expected==0:
                            struct.pack_into('<Q',wanted_runtime,232,values['entry_rsp'].value)
                            assert values['admitted'].value==1 and values['fatal'].value==values['fatal_status'].value==0
                            report['memory_capture_entries']+=1
                        else:
                            assert values['admitted'].value==0 and values['fatal'].value==1 and values['fatal_status'].value==expected
                            report['refusal_entries']+=1
                        assert bytes(observation)==GUARD+after+GUARD
                        assert bytes(runtime_root)==GUARD+wanted_runtime+GUARD
                        report['controlled_terminal_calls']+=len(events)
                        traces.append(dict(idt_status=idt_status,tss_status=tss_status,repeat=repeat,
                            before_observation=before.hex(),after_observation=after.hex(),
                            before_runtime=bytes(before_runtime).hex(),after_runtime=bytes(wanted_runtime).hex(),
                            result=result,observations=actual,telemetry={name:value.value for name,value in values.items()}))
                        before, before_runtime=after,bytes(wanted_runtime)
        assert (report['native_entries'],report['controlled_terminal_calls'],report['memory_capture_entries'],report['refusal_entries'])==(368,560,16,352)
        assert C.string_at(base+text['address'],text['size'])==text['data'] and C.string_at(idtr,10)==b'\x5a'*10
        native.verify(part)
        assert native_report.read_bytes()==report_bytes and native.identity(native_report)==receipt
        assert fixture_source()==raw
        for relative,identity in source_inputs.items():assert native.identity(ROOT/relative)==identity
        for identity in tools.values():assert native.identity(identity['path'])==identity
        for path,digest in zip(paths,hashes,strict=True):assert native.sha(path.read_bytes())==digest
        trace_path=output/'traces.json';trace_path.write_text(json.dumps(traces,indent=2,sort_keys=True)+'\n')
        report.update(status='PASS',native_report=receipt,commands=commands,tools=tools,source_inputs=source_inputs,
            fixture_source=native.identity(source),fixture_observer=native.identity(observer),
            controlled_terminals=native.identity(double),library=native.identity(library),traces=native.identity(trace_path),
            seed=native.identity(output/'seed.bin'),native_object=part['caller'],native_binding=native_binding,
            production_transport_binding=binding,production_transport_copied_verbatim=True,
            payload_bytes_compared=368*544,guard_bytes_compared=368*128,controlled_idt_calls=368,controlled_tss_calls=192,
            repeated_root_calls=184,full_terminal_result_bits=64,idtr_scalar=idtr,selector_scalar=0x20,
            idt_refusal_preserves_tss_observations=True,memory_rsp_capture_only_after_zero=True,
            original_loaded_native_text_unchanged=True,all_root_guards_preserved=True,
            original_privileged_terminal_objects_linked=False,descriptor_construction_executed=False,
            controlled_import_kind='host-only full-root C observation; original IDT and TSS terminals absent')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.native_report,args.output)
    print(json.dumps({name:report[name] for name in ('status','native_entries','controlled_terminal_calls','memory_capture_entries','refusal_entries')}))


if __name__=='__main__':main()
