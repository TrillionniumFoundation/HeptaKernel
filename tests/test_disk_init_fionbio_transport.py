#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute candidate FIONBIO callback transport with explicit callee doubles.

This verifies exact production assembly dispatch, full-width owner statuses,
u32 private decline and captured-slot reloads. It executes no HIA callee and
does not qualify an ELF image, native metadata, Linux behavior or a guest.
The new provider receives both resident legacy pages; the original fallback
retains its own unchanged 4096-byte virtual window.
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
    raise SystemExit('FIONBIO transport controls require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_nonblock_runtime as runtime
import disk_init_fionbio_transport_binding as binding
BOOT=ROOT/'arch/x86_64/disk_init_fionbio_boot.S'
BASE_BOOT_GIT_BLOB='da4ca16c9e88cc617be74416741907ea8835815f'
MASK=(1<<64)-1
GUARD=b'\xa7'*64
REGISTERS=('rbx','rbp','r12','r13','r14','r15')
SENTINELS=(0x0123456789abcdef,0xfedcba9876543210,0x8877665544332211,
    0x1122334455667788,0x8000000000000001,0xffff00000000ffff)
BEGIN_REFUSALS=(1,16,1<<32,(1<<32)|16,1<<63,MASK,MASK-21)
BRIDGE_RESULTS=(0,16,18,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)|16,MASK)
END_RESULTS=(0,16,18,1<<32,(1<<32)|16,1<<63,MASK)
FIONBIO_DECLINES=(binding.DECLINE_U32,(1<<32)|binding.DECLINE_U32,
    (MASK^0xffffffff)|binding.DECLINE_U32)
FIONBIO_RESULTS=(0,1,2,3,4,5,6,17,0x7fffffff,0x80000000,0xffffffff,
    1<<32,(1<<32)|17,MASK)
identity,sha=runtime.identity,runtime.sha

def source_binding():
    original=runtime.BOOT.read_bytes();candidate=BOOT.read_bytes()
    blob=hashlib.sha1(b'blob '+str(len(original)).encode()+b'\0'+original).hexdigest()
    assert blob==BASE_BOOT_GIT_BLOB
    first=b'nonblock_begin_guard_return:\n';last=b'bridge_arguments_site:\n'
    assert candidate.count(first)==candidate.count(last)==1
    a=candidate.index(first)+len(first);b=candidate.index(last)
    assert candidate[:a]+candidate[b:]==original
    assert candidate[a:b].count(b'    call ')==1
    assert b'call native_disk_init_fionbio_frame\n' in candidate[a:b]
    return dict(original=identity(runtime.BOOT),candidate=identity(BOOT),
        original_git_blob=blob,exact_original_restored_after_removing_one_insertion=True,
        insertion_bytes=b-a,insertion_sha256=sha(candidate[a:b]))

def production_fragment():
    source=BOOT.read_text()
    first,last='nonblock_begin_arguments_site:\n','callback_finish_arguments_site:\n'
    assert source.count(first)==source.count(last)==1
    fragment=source[source.index(first):source.index(last)+len(last)]
    assert fragment.count('    call ')==4
    assert [line.strip() for line in fragment.splitlines() if line.strip().startswith('call ')]==[
        'call native_disk_init_nonblock_begin','call native_disk_init_fionbio_frame',
        'call native_disk_init_usercopy_frame','call native_disk_init_nonblock_end']
    assert all(token not in fragment for token in ('%cr','swapgs','syscall\n','hlt','cli\n'))
    return fragment

def record_order(value):
    return ('    movq transport_order(%rip),%r10\n'
        '    shlq $4,%r10\n'+'    orq $'+str(value)+',%r10\n'+
        '    movq %r10,transport_order(%rip)\n')


def fixture_source():
    saved=''.join(f'    movabsq $0x{value:016x},%{name}\n'
        for name,value in zip(REGISTERS,SENTINELS,strict=True))
    observed=''.join(f'    movq %{name},transport_final+{16+8*i}(%rip)\n'
        for i,name in enumerate(REGISTERS))
    prefix='''/* Ordinary transport test doubles; no privileged entry or terminal. */
.equ COPY_BASE,0x600000
.text
.global fionbio_transport_invoke
.type fionbio_transport_invoke,@function
fionbio_transport_invoke:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rsp,transport_top(%rip)
.set tls_get_owned_guard_return,nonblock_begin_arguments_site
'''+saved
    tail='''    movq $1,transport_choice(%rip)
'''+record_order(5)+'''    jmp transport_done
process_exit:
    movq $2,transport_choice(%rip)
'''+record_order(6)+'''    jmp transport_done
transport_done:
    movq %rax,transport_final(%rip)
    movq %rsp,transport_final+8(%rip)
'''+observed+'''    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size fionbio_transport_invoke,.-fionbio_transport_invoke
/* Preserve both production refusal guards as exact rel32 encodings. */
.fill 256,1,0x90
fatal_status:
    movq $3,transport_choice(%rip)
'''+record_order(7)+'''    jmp transport_done
'''
    doubles=''
    for index,name in enumerate(('native_disk_init_nonblock_begin','native_disk_init_fionbio_frame',
            'native_disk_init_usercopy_frame','native_disk_init_nonblock_end')):
        doubles+=f'.global {name}\n.type {name},@function\n{name}:\n'
        doubles+=record_order(index+1)
        doubles+=f'    incq transport_counts+{8*index}(%rip)\n'
        for n,reg in enumerate(('rdi','rsi','rdx','rcx','r8','r9','rsp')):
            doubles+=f'    movq %{reg},transport_arguments+{64*index+8*n}(%rip)\n'
        doubles+=f'    movq transport_statuses+{8*index}(%rip),%rax\n'
        doubles+=f'    movq %rax,transport_arguments+{64*index+56}(%rip)\n'
        if index<3:
            doubles+=f'''    cmpq $0,transport_relocate(%rip)
    je .Lkeep_slot_{index}
    movq transport_next_frames+{8*index}(%rip),%r10
    movq %r10,captured_frame(%rip)
.Lkeep_slot_{index}:
'''
        # Every caller-saved argument register is destroyed before returning.
        for reg in ('rdi','rsi','rdx','rcx','r8','r9','r10','r11'):
            doubles+=f'    movabsq $0xdedecafebaadf00d,%{reg}\n'
        doubles+=f'    ret\n.size {name},.-{name}\n'
    data='''.data
.balign 16
.global transport_raw0,transport_raw1,transport_raw2,transport_raw3,transport_context_backing
.global transport_slot_backing,transport_top,transport_order,transport_choice
.global transport_counts,transport_arguments,transport_statuses,transport_final
.global transport_relocate,transport_next_frames,transport_user_backing
transport_raw0: .fill 288,1,0
.balign 16
transport_raw1: .fill 288,1,0
.balign 16
transport_raw2: .fill 288,1,0
.balign 16
transport_raw3: .fill 288,1,0
.balign 4096
.fill 4032,1,0
transport_user_backing:
    .fill 64,1,0xa7
user_first: .fill 4096,1,0
user_second: .fill 4096,1,0
    .fill 64,1,0xa7
.balign 16
transport_context_backing:
    .fill 64,1,0xa7
system_context:
    .fill 122880,1,0
system_context_end:
    .fill 64,1,0xa7
.balign 16
transport_slot_backing:
    .fill 64,1,0xa7
captured_frame:
    .quad 0
    .fill 64,1,0xa7
transport_top: .quad 0
transport_order: .quad 0
transport_choice: .quad 0
transport_counts: .fill 32,1,0
transport_arguments: .fill 256,1,0
transport_statuses: .fill 32,1,0
transport_final: .fill 64,1,0
transport_relocate: .quad 0
transport_next_frames: .fill 24,1,0
.section .note.GNU-stack,"",@progbits
'''
    return (prefix+production_fragment()+tail+doubles+data).encode()


def cases():
    for relocate in (False,True):
        for begin in BEGIN_REFUSALS:
            yield dict(begin=begin,fionbio=MASK,bridge=MASK,end=0,relocate=relocate)
        for fionbio in FIONBIO_DECLINES:
            for bridge in BRIDGE_RESULTS:
                for end in END_RESULTS:
                    yield dict(begin=0,fionbio=fionbio,bridge=bridge,end=end,relocate=relocate)
        for fionbio in FIONBIO_RESULTS:
            assert fionbio&0xffffffff!=binding.DECLINE_U32
            for end in END_RESULTS:
                yield dict(begin=0,fionbio=fionbio,bridge=MASK,end=end,relocate=relocate)

def run(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema='heptakernel.disk-init-fionbio-transport-component.v2',
        status='FAIL',output=str(output),host_transport_calls=0,
        real_hia_owner_executions=0,original_runtime_image_executions=0,
        privileged_calls=0,guest_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD',explicit_callee_test_doubles=True)
    commands=[];traces=[]
    def command(argv):
        process=subprocess.run([str(x) for x in argv],capture_output=True,timeout=60)
        index=len(commands)
        (output/f'command-{index}.stdout').write_bytes(process.stdout)
        (output/f'command-{index}.stderr').write_bytes(process.stderr)
        commands.append(dict(argv=[str(x) for x in argv],returncode=process.returncode,
            stdout=identity(output/f'command-{index}.stdout'),
            stderr=identity(output/f'command-{index}.stderr')))
        assert process.returncode==0,process.stderr.decode(errors='replace')
    try:
        authored=source_binding()
        paths=set(runtime.source_paths())|{Path(__file__).resolve(),
            Path(binding.__file__).resolve(),BOOT}
        inputs={str(p.resolve()):identity(p) for p in sorted(paths)}
        tools={name:identity(Path(shutil.which(name) or '').resolve()) for name in ('cc','ld')}
        tools['python']=identity(Path(sys.executable).resolve())
        source,observer,library=output/'transport.S',output/'transport.o',output/'transport.so'
        source_bytes=fixture_source();source.write_bytes(source_bytes)
        command([tools['cc']['path'],'-m64','-c','-fPIC','-nostdlib',source,'-o',observer])
        observer_before=identity(observer)
        command([tools['ld']['path'],'-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
            '-o',library,observer])
        assert identity(observer)==observer_before
        image=runtime.elf(library.read_bytes())
        symbols={name:row['value'] for name,row in image['symbols'].items()}
        transport_binding=binding.bind_callback(library,library,symbols,runtime.elf)
        assert transport_binding['provider_roots']==[160,8192,122880]
        assert transport_binding['original_provider_roots']==[160,4096,122880]
        assert transport_binding['provider_status_bits']==32
        assert transport_binding['begin_status_bits']==transport_binding['end_status_bits']==64
        subject=C.CDLL(str(library));entry=subject.fionbio_transport_invoke
        entry.argtypes=[];entry.restype=C.c_uint64
        raw_roots=[(C.c_ubyte*288).in_dll(subject,'transport_raw'+str(i)) for i in range(4)]
        user=(C.c_ubyte*8320).in_dll(subject,'transport_user_backing')
        context=(C.c_ubyte*123008).in_dll(subject,'transport_context_backing')
        slot=(C.c_ubyte*136).in_dll(subject,'transport_slot_backing')
        top=C.c_uint64.in_dll(subject,'transport_top')
        order=C.c_uint64.in_dll(subject,'transport_order')
        choice=C.c_uint64.in_dll(subject,'transport_choice')
        counts=(C.c_uint64*4).in_dll(subject,'transport_counts')
        arguments=(C.c_uint64*32).in_dll(subject,'transport_arguments')
        statuses=(C.c_uint64*4).in_dll(subject,'transport_statuses')
        final=(C.c_uint64*8).in_dll(subject,'transport_final')
        relocate=C.c_uint64.in_dll(subject,'transport_relocate')
        next_frames=(C.c_uint64*3).in_dll(subject,'transport_next_frames')
        pointers=[C.addressof(root)+64 for root in raw_roots]
        context_pointer=C.addressof(context)+64
        user_pointer=C.addressof(user)+64
        assert user_pointer%4096==0
        allocated=sorted((C.addressof(root),C.addressof(root)+C.sizeof(root))
            for root in [*raw_roots,user,context,slot])
        assert all(a[1]<=b[0] for a,b in zip(allocated,allocated[1:]))
        load_base=C.cast(entry,C.c_void_p).value-symbols['fionbio_transport_invoke']
        text=image['sections']['.text'];text_before=text['data']
        assert C.string_at(load_base+text['address'],text['size'])==text_before
        seed=secrets.token_bytes(32)
        for index,case in enumerate(cases()):
            before=[]
            for n,root in enumerate([*raw_roots,user,context]):
                size=160 if n<4 else 8192 if n==4 else 122880
                payload=hashlib.shake_256(seed+struct.pack('<QQ',index,n)).digest(size)
                raw=GUARD+payload+GUARD;before.append(raw)
                assert len(raw)==C.sizeof(root)
                C.memmove(C.addressof(root),raw,len(raw))
            C.memmove(C.addressof(slot),GUARD+struct.pack('<Q',pointers[0])+GUARD,136)
            for array in (counts,arguments,final):
                C.memset(C.addressof(array),0,C.sizeof(array))
            order.value=choice.value=0
            statuses[:]=[case['begin'],case['fionbio'],case['bridge'],case['end']]
            relocate.value=int(case['relocate']);next_frames[:]=pointers[1:]
            returned=entry();result['host_transport_calls']+=1
            begin_failed=case['begin']!=0
            delegated=not begin_failed and case['fionbio']&0xffffffff==binding.DECLINE_U32
            expected_choice=3 if begin_failed else (1 if case['end']==0 else 2 if case['end']==16 else 3)
            suffix={1:5,2:6,3:7}[expected_choice]
            expected_order=0x17 if begin_failed else ((0x1234 if delegated else 0x124)<<4)|suffix
            expected_return=case['begin'] if begin_failed else case['end']
            expected_counts=[1,0,0,0] if begin_failed else ([1,1,1,1] if delegated else [1,1,0,1])
            assert returned==expected_return and choice.value==expected_choice and order.value==expected_order
            assert list(counts)==expected_counts
            assert top.value and top.value%16==0
            assert list(final)==[expected_return,top.value,*SENTINELS]
            rows=[list(arguments[8*i:8*i+8]) for i in range(4)]
            assert rows[0][:4]==[pointers[0],160,context_pointer,122880]
            assert rows[0][6]==top.value-8 and rows[0][7]==case['begin']
            if not begin_failed:
                fionbio_frame=pointers[1] if case['relocate'] else pointers[0]
                assert rows[1][:6]==[fionbio_frame,160,user_pointer,8192,context_pointer,122880]
                assert rows[1][7]==case['fionbio']
                if delegated:
                    provider_frame=pointers[2] if case['relocate'] else pointers[0]
                    assert rows[2][:6]==[provider_frame,160,0x600000,4096,context_pointer,122880]
                    assert rows[2][7]==case['bridge']
                else:
                    assert rows[2]==[0]*8
                selected_status=case['bridge'] if delegated else case['fionbio']
                end_frame=pointers[3 if delegated else 2] if case['relocate'] else pointers[0]
                assert rows[3][:5]==[end_frame,160,context_pointer,122880,selected_status&0xffffffff]
                assert rows[3][7]==case['end']
                assert all(rows[i][6]==top.value-8 for i,count in enumerate(expected_counts) if count)
            else:
                assert rows[1]==rows[2]==rows[3]==[0]*8
            slot_index=1 if begin_failed else 3 if delegated else 2
            expected_slot=pointers[slot_index] if case['relocate'] else pointers[0]
            assert bytes(slot)==GUARD+struct.pack('<Q',expected_slot)+GUARD
            after=[bytes(root) for root in [*raw_roots,user,context]]
            assert after==before
            traces.append(dict(case=case,returned=returned,choice=choice.value,order=order.value,
                call_counts=list(counts),arguments=rows,top=top.value,final=list(final),
                pointers=pointers,context_pointer=context_pointer,user_pointer=user_pointer,slot_pointer_after=expected_slot,
                delegated_to_original_provider=delegated,
                complete_root_comparisons=[dict(bytes=len(raw),sha256=sha(raw)) for raw in after],
                full_payload_and_both_guard_regions_equal=True))
        assert result['host_transport_calls']==len(traces)==588
        assert sum(bool(t['case']['begin']) for t in traces)==14
        assert sum(t['delegated_to_original_provider'] for t in traces)==378
        assert sum(not t['case']['begin'] and not t['delegated_to_original_provider'] for t in traces)==196
        assert C.string_at(load_base+text['address'],text['size'])==text_before
        assert fixture_source()==source_bytes and source_binding()==authored
        for path,row in inputs.items():
            assert identity(path)==row
        for row in tools.values():
            assert identity(row['path'])==row
        for index,item in enumerate(commands):
            assert item['stdout']==identity(output/f'command-{index}.stdout')
            assert item['stderr']==identity(output/f'command-{index}.stderr')
        trace_path=output/'traces.json'
        trace_path.write_text(json.dumps(dict(seed=seed.hex(),calls=traces),indent=2,sort_keys=True)+'\n')
        assert json.loads(trace_path.read_bytes())['calls']==traces
        result.update(status='PASS',source_inputs=inputs,source_binding=authored,tools=tools,
            production_transport_binding=transport_binding,
            production_fragment_sha256=sha(production_fragment().encode()),fixture_source=identity(source),
            fixture_object=identity(observer),fixture_library=identity(library),traces=identity(trace_path),
            begin_refusal_cases=14,original_provider_cases=378,fionbio_handled_or_diagnostic_cases=196,
            full_u64_begin_and_end_results=True,provider_result_zero_extended_from_u32=True,
            private_decline_compared_as_u32=True,caller_saved_registers_clobbered_by_doubles=True,
            root_reload_tested_after_captured_slot_changes=True,
            terminal_and_fatal_selection_after_end=True,callee_saved_registers_preserved=True,
            original_stack_pointer_restored=True,whole_loaded_fixture_text_reread=True,
            root_payload_bytes_compared=588*(4*160+8192+122880),root_guard_bytes_compared=588*7*128,
            two_legacy_pages_reloaded_and_preserved=True,
            native_ordinary_semantics_qualified=False,pc_q35_execution_qualified=False,
            historical_command_log_identity_bound=True,commands=commands)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),commands=commands)
        raise
    finally:
        (output/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=run(args.output)
    print(json.dumps({key:result[key] for key in ('status','host_transport_calls','guest_executions','runtime_qualified')}))

if __name__=='__main__':
    main()
