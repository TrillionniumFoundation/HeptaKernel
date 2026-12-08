#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real raw high-RAX Linux I/O through native request copy and normalization."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools'), str(ROOT)]
import test_guest_native_vfs_linked_io as linked
import test_guest_native_vfs_exec_pio_syscalls as pio
import vfs_linked_io_guest_scenario as scenario
import build_hia_linux_vfs_io as build
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf as parse_elf
from build_guest_open import run, sha, symbols, text_section

HIGH = 0xA5A55A5A00000000
COPY_SOURCE = 'src/x86_vfs_request_copy.hepta'
COPY_EXPORT = 'native_vfs_request_copy'
IO_OBSERVER = 'tests/fixtures/vfs_linux_io_observer.S'
COPY_OBSERVER = 'tests/fixtures/vfs_linux_request_copy_observer.S'
CASES = ('ok', 'skip-normalization', 'copy-clear-r10')
CANARIES = (struct.pack('<Q', 0x4C494E5558524551), struct.pack('<Q', 0x434F505947554152))


def raw_number(phase, nr, old_calls=38):
    return HIGH | nr if phase >= old_calls and nr in (0, 1, 17, 18) else nr


def frozen():
    names = set(linked.frozen())
    names.update((COPY_SOURCE, IO_OBSERVER, COPY_OBSERVER, 'src/x86_linux_vfs_io_dispatch.hepta'))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                names.add(str(path.relative_to(ROOT)))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    records = linked.derive(out)
    def replace(name, before, after, reason):
        path = ROOT / name; assert path.read_bytes() == before
        stem = out / 'linux-derivations' / str(len(records))
        original, derived = stem / 'original' / name, stem / 'derived' / name
        original.parent.mkdir(parents=True, exist_ok=True); derived.parent.mkdir(parents=True, exist_ok=True)
        original.write_bytes(before); derived.write_bytes(after); path.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
            original=str(original), derived=str(derived), reason=reason))
    name = 'tests/guest_file_exec_program.S'; before = (ROOT / name).read_bytes()
    old = b'    movl $\\nr, %eax\n'
    new = (b'    .if (\\nr == 0) || (\\nr == 1) || (\\nr == 17) || (\\nr == 18)\n'
           b'    movabsq $0xa5a55a5a00000000+\\nr, %rax\n'
           b'    .else\n    movl $\\nr, %eax\n    .endif\n')
    assert before.count(old) == 1
    replace(name, before, before.replace(old, new),
            'Every post-exec I/O executes SYSCALL with nonzero high RAX bits; identical ELF runs on Linux.')
    name = 'arch/x86_64/vfs_guest_open.inc.S'; before = (ROOT / name).read_bytes(); after = before
    for value in (1, 17, 18):
        old = ('    cmpq $' + str(value) + ', %rax\n').encode()
        new = ('    cmpl $' + str(value) + ', %eax\n').encode()
        # Restrict the edit to outer family routing, never saved request bytes.
        a, b = after.index(b'gopen_dispatch:\n'), after.index(b'gopen_dispatch_return:\n')
        middle = after[a:b]; assert middle.count(old) == 1
        after = after[:a] + middle.replace(old, new) + after[b:]
    a = after.index(b'gopen_io:\n'); b = after.index(b'#include "vfs_guest_open_otrunc.inc.S"', a)
    bridge = '''.global gopen_state,gopen_phase
gopen_io:
    /* NON-HIA argument transport; the HIA copy preserves the raw saved view. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    leaq gopen_linux_request(%rip), %rdx
    movl $128, %ecx
    call native_vfs_request_copy
    testl %eax, %eax
    jne gopen_internal
    leaq gopen_linux_request(%rip), %rdi
    movl $128, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    leaq gopen_state(%rip), %r8
    movl $9024, %r9d
    call native_linux_vfs_io_dispatch
    movslq %eax, %rax
    jmp gopen_dispatch_return
.pushsection .data.boot,"aw",@progbits
.balign 16
gopen_linux_request_guard:
    .quad 0x4c494e5558524551
gopen_linux_request:
    .fill 128,1,0xa5
    .quad 0x434f505947554152
.popsection

'''
    after = after[:a] + bridge.encode() + after[b:]
    replace(name, before, after,
        'Route only the four I/O families by low32; native HIA copies raw saved bytes and then normalizes the separate guarded working request.')
    return records


def prepare(case):
    prepared = linked.prepare('ok'); normal = prepared['normal_history']
    if case != 'ok':
        history = [dict(row) for row in normal[:48]]
        row = history[-1]; assert row['phase'] == 47 and row['case'][1] == 17
        if case == 'skip-normalization':
            result, data = -38, b''
        else:
            assert case == 'copy-clear-r10'
            result, data = 4, b'\x7fELF'
        history[-1] = dict(row, case=row['case'][:6] + (result,) + row['case'][7:],
                           after=row['before'], read_bytes=data)
        prepared.update(history=history, rows=[row['case'] for row in history])
    prepared.update(case=case, mutant=None if case == 'ok' else case)
    return prepared


def compile_base(args, out):
    objects, config = pio.raw.compile_base(args)
    for alias in linked.RETIRED:
        assert alias in objects; del objects[alias]
    linux = build.build_bundle(args.link_views_compiler_dir / 'compiler-rebuilt-2', args.compiler, out / 'linux-base')
    directory = out / 'production-bundle'; directory.mkdir()
    copied = build.strict.compile_twice(args.link_views_compiler_dir / 'compiler-rebuilt-2', directory,
                                       'request-copy', (ROOT / COPY_SOURCE).read_bytes())
    copied['exported'] = COPY_EXPORT
    paths = [*linux['object_paths'], copied['path']]
    receipt = build.strict.admit_and_link(args.compiler, directory, list(map(Path, paths)), build.EXPORT)
    expected = [row['object_sha256'] for row in linux['linked']['bindings']] + [copied['object_sha256']]
    assert [row['object_sha256'] for row in receipt['linked']['bindings']] == expected
    production = dict(object_paths=paths, expected_object_sha256=expected,
        linux_build=linux, copy_object=copied, tools=linux['provider_build']['tools'], **receipt)
    return objects, config, production


def compile_control(args, out, case, production):
    if case == 'ok':
        return None
    directory = out / (case + '-bundle'); directory.mkdir()
    if case == 'skip-normalization':
        source = build.SOURCE.read_bytes(); symbol = build.EXPORT
        old = b'high_begin:usize = const() {"value":4}'
        new = b'high_begin:usize = const() {"value":8}'
    else:
        assert case == 'copy-clear-r10'
        source = (ROOT / COPY_SOURCE).read_bytes(); symbol = COPY_EXPORT
        old = b'  okay:u32 = const() {"value":0}'
        new = (b'  bad_at:usize = const() {"value":64}\n'
               b'  bad_value:u8 = const() {"value":0}\n'
               b'  _ = buffer.store(copy_destination,bad_at,bad_value)\n' + old)
    assert source.count(old) == 1
    source = source.replace(old, new).replace(symbol.encode(), (symbol + '_control').encode())
    row = build.strict.compile_twice(args.link_views_compiler_dir / 'compiler-rebuilt-2', directory, 'control', source)
    row['exported'] = symbol + '_control'
    subject = production['linux_build']['entry_object'] if case == 'skip-normalization' else production['copy_object']
    assert row['object_sha256'] != subject['object_sha256']
    paths = [*production['object_paths'], row['path']]
    receipt = build.strict.admit_and_link(args.compiler, directory, list(map(Path, paths)), build.EXPORT)
    return dict(object_paths=paths, expected_object_sha256=[*production['expected_object_sha256'], row['object_sha256']],
                control_object=row, tools=production['tools'], **receipt)


def copy_host_checks(production):
    library = C.CDLL(str(Path(production['linked']['path']).resolve()))
    function = getattr(library, COPY_EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 2; function.restype = C.c_uint32
    checks = []
    for source_size, destination_size in ((128, 128), (0, 128), (127, 128), (129, 128),
                                          (128, 0), (128, 127), (128, 129), (0, 0)):
        raw = bytes((index * 37 + 11) % 256 for index in range(128))
        source = C.create_string_buffer(b'A' * 16 + raw + b'B' * 16)
        target = C.create_string_buffer(b'C' * 16 + b'\xa5' * 128 + b'D' * 16)
        before_source, before_target = source.raw, target.raw
        result = function(C.addressof(source) + 16, source_size, C.addressof(target) + 16, destination_size)
        valid = source_size == destination_size == 128
        expected = b'C' * 16 + raw + b'D' * 16 + b'\0' if valid else before_target
        assert result == int(not valid) and source.raw == before_source and target.raw == expected
        checks.append(dict(source_length=source_size, destination_length=destination_size, result=result,
                           whole_source_and_target_match=True, canaries_unchanged=True))
        if not valid:
            # Both addresses are inaccessible. A guard that loads/copies before
            # rejecting a malformed shape terminates the isolated child.
            child = os.fork()
            if child == 0:
                value = function(1, source_size, 4097, destination_size)
                os._exit(0 if value == 1 else 101)
            _, status = os.waitpid(child, 0)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (source_size, destination_size, status)
            checks[-1]['inaccessible_source_and_destination_refused_without_fault'] = True
    return checks


def bundle_binding(kernel, bundle, payloads=None):
    final = parse_elf(Path(kernel).read_bytes()); text = final['sections']['.text']; rows = []
    for index, path in enumerate(bundle['object_paths']):
        raw = Path(path).read_bytes() if payloads is None else payloads[index]
        assert sha(raw) == bundle['expected_object_sha256'][index]
        original = parse_elf(raw)
        name, entry = next((name, row) for name, row in original['symbols'].items() if row['info'] == 18 and row['section'] == 1)
        base = final['symbols'][name]['value'] - entry['value']; expected = bytearray(original['sections']['.text']['data']); relocations = []
        section = original['sections']['.rela.text']
        for at in range(0, section['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', section['data'], at)
            target_name = original['records'][info >> 32]['name']; target = final['symbols'][target_name]['value']
            assert info & 0xffffffff == 4 and addend == -4 and expected[offset - 1] == 0xe8
            assert expected[offset:offset + 4] == bytes(4)
            displacement = target + addend - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=target_name, target=target, displacement=displacement))
        start = base - text['address']; assert start >= 0 and text['data'][start:start + len(expected)] == expected
        assert bundle['linked']['bindings'][index]['object_sha256'] == sha(raw)
        rows.append(dict(path=path, exported=name, object_sha256=sha(raw), original_text_sha256=sha(original['sections']['.text']['data']),
            linked_text_sha256=sha(bytes(expected)), bytes=len(expected), base=base,
            only_declared_rel32_changed=True, same_objects_as_native_prelink=True, relocations=relocations))
    assert sum(len(row['relocations']) for row in rows) == bundle['prelink']['relocations']
    return rows


def verify_linked(record, prepared):
    core = pio.raw.single_build.verify_linked(Path(record['elf']), Path(record['image']), record['objects'],
        prepared['payloads']['parent'], prepared['sites'], prepared['old_calls'])
    assert text_section(record['elf']) == text_section(record['image'])
    assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
    assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
    return dict(core=core, cross_object_bindings=bundle_binding(record['elf'], record['bundle']))


def link(out, prepared, base, config, production, control):
    case = prepared['case']; objects = {name: dict(meta) for name, meta in base.items()}
    for meta in objects.values(): meta['object'] = str(Path(meta['object']).resolve())
    flags = ['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
        'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE', 'HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS',
        'HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS', pio.raw.FLAG, *config['flags']]
    boot, entry_observer, copy_observer, kernel, image = (out / (case + suffix) for suffix in (
        '-boot.o', '-entry-observer.o', '-copy-observer.o', '.elf', '-multiboot.elf'))
    run('cc', *['-D' + flag + '=1' for flag in flags], '-c', '-m64', '-nostdlib', '-fno-pie', '-o', boot, 'arch/x86_64/boot.S')
    privilege = pio.raw.raw_capture.boot_checks(boot)
    disassembly = subprocess.check_output(['objdump', '-dr', boot], text=True)
    assert all(name not in disassembly for name in (*linked.RETIRED, 'native_vfs_exec_io_syscalls', 'native_vfs_exec_pio_syscalls'))
    assert disassembly.count(build.EXPORT + '-') == disassembly.count(COPY_EXPORT + '-') == 1
    for path, fixture, flag in ((entry_observer, IO_OBSERVER, 'ENTRY' if case == 'skip-normalization' else None),
                                 (copy_observer, COPY_OBSERVER, 'COPY' if case == 'copy-clear-r10' else None)):
        definitions = ['-DHEPTAKERNEL_LINUX_IO_' + flag + '_CONTROL=1'] if flag else []
        run('cc', *definitions, '-c', '-m64', '-nostdlib', '-fno-pie', '-o', path, fixture)
    bundle = production if control is None else control
    gate_directory = out / (case + '-guest-prelink'); gate_directory.mkdir()
    gate_library, gate, gate_receipt = build.strict.load_gate(gate_directory, ROOT / 'src/hia_view_prelink.hepta',
                                                           Path(production['tools']['core']['path']))
    with sealed_objects(bundle['object_paths'], bundle['expected_object_sha256']) as snapshot:
        payload = build.strict.bundle(snapshot['payloads']); code, answer, workspace = build.strict.gate_call(gate, payload)
        (gate_directory / 'bundle.bin').write_bytes(payload); (gate_directory / 'output.bin').write_bytes(answer)
        (gate_directory / 'workspace.bin').write_bytes(workspace)
        assert code == 0 and answer[:8] == b'HIALVO01'
        assert struct.unpack_from('<3Q', answer, 8) == tuple(bundle['prelink'][name] for name in ('objects', 'records', 'relocations'))
        command = ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '--wrap=' + build.EXPORT, '--wrap=' + COPY_EXPORT, '-T', 'arch/x86_64/linker.ld', '-o', str(kernel),
            str(boot), str(entry_observer), str(copy_observer), *[meta['object'] for meta in objects.values()], *map(str, snapshot['paths'])]
        process = subprocess.run(command, capture_output=True, timeout=30, pass_fds=snapshot['descriptors'])
        assert process.returncode == 0, process.stderr
        binding = bundle_binding(kernel, bundle, snapshot['payloads'])
        verify_originals(bundle['object_paths'], snapshot['payloads'])
        receipt = dict(code=code, native_gate=gate_receipt, admitted_object_sha256=snapshot['sha256'],
            objects=len(snapshot['paths']), memfd_seals=snapshot['seals'], input_sha256=sha(payload),
            output_sha256=sha(answer), workspace_sha256=sha(workspace), gate_and_static_link_share_sealed_bytes=True,
            original_evidence_reread=True)
    assert not subprocess.check_output(['nm', '-u', kernel]).strip(); run('objcopy', '-O', 'elf32-i386', kernel, image)
    table = symbols(kernel); assert all(name not in table for name in linked.RETIRED)
    spans = sorted((table[name], table[name] + size, name) for name, size in (
        ('gopen_saved', 128), ('gopen_state', 9024), ('gopen_linux_request_guard', 144),
        ('linux_io_observation_count', 8), ('linux_io_observation', 26560),
        ('linux_io_guard', 48),
        ('linux_copy_observation_count', 8), ('linux_copy_observation', 608),
        ('gopen_capture_descriptor', 16), ('gopen_capture_frame', 8), ('gopen_capture_context', 56),
        ('gopen_exec_selected_frame', 160), ('gexec_tx', 13456), ('gexec_reply', 9024),
        ('gexec_tables_a', 12288), ('gexec_tables_b', 12288), ('stack_bottom', 262144)))
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    fixtures = {}
    for name in ('constants.inc.S', 'user-calls.inc.S', 'return-sites.inc.S', 'initial-state.bin', 'expected-state.bin', 'program.bin'):
        data = Path('build/guest-file-exec-' + name).read_bytes(); path = out / (case + '-' + name)
        path.write_bytes(data); fixtures[str(path)] = sha(data)
    record = dict(case=case, elf=str(kernel), image=str(image), objects=objects, bundle=bundle, guest_prelink=receipt,
        elf_sha256=sha(kernel.read_bytes()), image_sha256=sha(image.read_bytes()), owned_spans=spans,
        assembly_privilege_sites=privilege, fixtures=fixtures, old_program_syscalls=prepared['old_calls'],
        tables=prepared['tables'], calls=prepared['calls'], raw_terminal_unchanged=True,
        raw_capture_and_working_request_disjoint=True, copy_and_normalization_are_native_hia=True,
        production_provider_bodies_unchanged=True, control_selected_only_after_exec=bool(control))
    record['binding'] = verify_linked(record, prepared); assert record['binding']['cross_object_bindings'] == binding
    return record


def capture_records(data,record,prepared):
    """Full raw capture/return checks, including partial deliberate UD2 cases.

    The prefix model supplies the actual native publication expectation. The
    separate full I/O observer below checks every post-exec data/state effect.
    """
    rows=pio.raw.parse(data);table=symbols(record['elf']);sequence=prepared['rows'];at=1
    assert rows[0]==('G',struct.pack('<3Q',0,0,table['gopen_capture_descriptor']))
    model=pio.raw.initial.Model();calls=[];publications=[];last_start=None;witnesses=0;final=None
    while at<len(rows):
        index=len(calls);item=sequence[index];kind,nr,a,b,c,d,wanted,_=item
        assert [x[0]for x in rows[at:at+2]]==['A','H']
        original=rows[at][1];context=struct.unpack('<7Q',rows[at+1][1]);at+=2
        rip=(0x400000+table['gopen_return_'+str(index)]-table['gopen_user_start'])if index<record['old_program_syscalls']else record['tables']['parent']['exec_return_'+str(index-record['old_program_syscalls'])]
        regs=dict(pio.raw.raw_capture.SEEDS,rax=raw_number(index,nr,record['old_program_syscalls']),rdi=a,rsi=b,rdx=c,r10=d,rcx=rip,r11=0x202,rip=rip,flags=0x202,rsp=0x602000,cs=0x43,ss=0x3b)
        expected=struct.pack('<20Q',*(regs[n]&pio.U64 for n in pio.raw.RAW));assert original==expected,(prepared['case'],index,'raw frame')
        assert context[:3]==(index+1,table['stack_top']-160,table['stack_top']-224)
        assert context[3]&0x600==0 and context[4:]==(table['gopen_capture_descriptor'],0,table['stack_top'])
        if last_start is not None:
            assert rows[at]==('U',last_start+struct.pack('<2Q',0,0x45584543534e4150));at+=1;witnesses+=1
        saved=struct.pack('<16Q',*(regs[n]&pio.U64 for n in pio.raw.SAVED));assert rows[at]==('B',saved);at+=1
        if nr in(3,32,8,72):
            label='L'if nr in(3,32)else'S';assert rows[at][0]==label
            phase,code,result=struct.unpack_from('<3Q',rows[at][1]);assert(phase,code,result)==(index+1,0,wanted&pio.U64)and rows[at][1][24:]==bytes(88);at+=1
        success=nr==59 and wanted==0
        if success:
            model,published=pio.raw.old_single.publication(rows,at,model,prepared['payloads']['parent'],table,'ok')
            published['call_sequence']=index;publications.append(published);at+=4
            new_rip,new_rsp=published['receipt_header'][6:8];assert new_rsp>=0x601800+176
        else:
            new_rip,new_rsp=rip,0x602000
            if index<record['old_program_syscalls']:pio.raw.setter_scenario.advance(model,item)
        call=dict(sequence=index,syscall=nr,raw_syscall=raw_number(index,nr,record['old_program_syscalls']),result=wanted,successful_exec=success,raw_sha256=sha(original),saved=saved.hex(),context=context)
        if nr==60:
            assert wanted==0 and rows[at]==('O',original)and rows[at+1]==('Z',prepared['expected_state'])
            final=rows[at+1][1];at+=2;calls.append(call);assert at==len(rows);break
        assert [r[0]for r in rows[at:at+5]]==['O','C','V','R','K']and rows[at][1]==original
        expected_saved=bytearray(saved)
        if success:struct.pack_into('<2Q',expected_saved,104,new_rip,0x202)
        q=struct.pack('<2Q',wanted&pio.U64,new_rsp);assert rows[at+1]==('C',q)and rows[at+2]==('V',bytes(expected_saved))
        code,unchanged,expected=pio.raw.constructor_model(q,bytes(expected_saved),b'\xa9'*160)
        assert code==0 and unchanged==expected_saved and rows[at+3][1]==expected
        assert rows[at+4]==('K',struct.pack('<4Q',table['gopen_exec_selected_frame'],table['gopen_capture_descriptor'],0,table['stack_top']))
        call.update(selected_frame=list(struct.unpack('<20Q',expected)),selected_frame_sha256=sha(expected))
        if success:last_start=expected
        calls.append(call);at+=5
    expected_count=len(sequence)
    assert len(calls)==expected_count and len(publications)==1
    assert witnesses==expected_count-record['old_program_syscalls']
    assert(final is None)if prepared['fault']or prepared['mutant']else(final==prepared['expected_state'])
    return dict(calls=calls,raw_captures=len(calls),selected_returns=sum('selected_frame'in row for row in calls),publications=publications,
      actual_cpl3_startup_witnesses=witnesses,final_state_sha256=sha(final)if final else None,original_capture_bytes_unchanged=True)


def copy_records(data):
    assert len(data) % 608 == 0
    result = []
    for at in range(0, len(data), 608):
        raw = data[at:at + 608]
        count, source_len, destination_len, code, source_ptr, destination_ptr, active, phase = struct.unpack_from('<8Q', raw)
        assert (count, source_len, destination_len, code) == (len(result) + 1, 128, 128, 0)
        result.append(dict(counter=count, source_ptr=source_ptr, destination_ptr=destination_ptr,
            active=active, phase=phase, source_before=raw[64:192], target_before=raw[192:336],
            source_after=raw[336:464], target_after=raw[464:608]))
    return result


def normalized(request):
    result = bytearray(request); low = struct.unpack_from('<i', result)[0]
    struct.pack_into('<q', result, 0, low)
    return bytes(result)


def check_io(io, copies, guards, captured, record, prepared, table):
    indices = [i for i, row in enumerate(prepared['rows']) if row[1] in (0, 1, 17, 18)]
    assert len(io) == len(copies) == len(indices) and len(guards) == len(io) * 48
    records, differences = [], []; previous_work = b'\xa5' * 128
    for phase, item, copy in zip(indices, io, copies):
        guard = guards[(item['counter'] - 1) * 48:item['counter'] * 48]
        guard_counter, guard_request = struct.unpack_from('<2Q', guard)
        assert guard_counter == item['counter'] and guard_request == table['gopen_linux_request']
        assert guard[16:] == b''.join(CANARIES * 2), (prepared['case'], phase, 'immediate pre/post entry guards')
        row, normal = prepared['history'][phase], prepared['normal_history'][phase]
        _, nr, fd, address, count, offset, wanted, payload = row['case']
        saved = bytes.fromhex(captured['calls'][phase]['saved']); after_exec = phase >= prepared['old_calls']
        assert struct.unpack_from('<Q', saved)[0] == raw_number(phase, nr, prepared['old_calls'])
        assert copy['source_before'] == copy['source_after'] == saved
        assert (copy['source_ptr'], copy['destination_ptr']) == (table['gopen_saved'], table['gopen_linux_request'])
        assert copy['active'] == int(after_exec) and copy['phase'] == phase
        assert (copy['target_before'][:8], copy['target_before'][-8:], copy['target_after'][:8], copy['target_after'][-8:]) == CANARIES * 2
        assert copy['target_before'][8:-8] == previous_work
        copied = bytearray(saved)
        if prepared['case'] == 'copy-clear-r10' and after_exec:
            copied[64] = 0
        assert copy['target_after'][8:-8] == copied
        assert item['input_before'] == copied
        expected_request = bytes(copied) if prepared['case'] == 'skip-normalization' and after_exec else normalized(copied)
        assert item['input_after'] == expected_request
        previous_work = expected_request
        assert (item['qptr'], item['uptr'], item['sptr']) == (table['gopen_linux_request'], 0x600000, table['gopen_state'])
        assert item['result'] == wanted and item['raw_u32'] == wanted & 0xffffffff
        user = bytearray(item['user_before'])
        if nr in (0, 17) and row['read_bytes']:
            user[address - 0x600000:address - 0x600000 + len(row['read_bytes'])] = row['read_bytes']
        if nr in (1, 18) and wanted > 0:
            assert user[address - 0x600000:address - 0x600000 + count] == payload
        assert (item['state_before'], item['state_after'], item['user_after']) == (row['before'], row['after'], user), (prepared['case'], phase, 'complete effects')
        assert item['state_before'][8992:] == item['state_after'][8992:]
        if nr in (17, 18): assert item['state_before'][:768] == item['state_after'][:768]
        normal_user = bytearray(item['user_before'])
        if nr in (0, 17) and normal['read_bytes']:
            normal_user[address - 0x600000:address - 0x600000 + len(normal['read_bytes'])] = normal['read_bytes']
        equal = (row['before'], row['after'], wanted, bytes(user), bytes(copied), expected_request) == (
            normal['before'], normal['after'], normal['case'][6], bytes(normal_user), saved, normalized(saved))
        if not equal: differences.append(phase)
        records.append(dict(phase=phase, nr=nr, raw_nr=raw_number(phase, nr, prepared['old_calls']), result=wanted,
            after_actual_exec=after_exec, raw_capture_saved_bytes_unchanged=True, copy_source_sha256=sha(saved),
            copy_output_sha256=sha(bytes(copied)), entry_input_sha256=sha(item['input_before']),
            normalized_request_sha256=sha(expected_request), original_model_equal=equal,
            request_canaries_unchanged=True, immediate_entry_guards_including_final_call=True,
            full_user_and_state_match=True, pin_bytes_unchanged=True,
            native_copy_counter=copy['counter'], native_entry_counter=item['counter'],
            state_before_sha256=sha(row['before']), state_after_sha256=sha(row['after']),
            user_before_sha256=sha(item['user_before']), user_after_sha256=sha(bytes(user)),
            copy_differing_offsets=[i for i, (a, b) in enumerate(zip(saved, copied)) if a != b],
            normalization_differing_offsets=[i for i, (a, b) in enumerate(zip(copied, expected_request)) if a != b]))
    return records, differences


def observe(args, out, record, prepared, board):
    case = prepared['case']; stem = case + '-' + board; table = symbols(record['elf'])
    trace, frames, states, copies, guards = (out / (stem + suffix) for suffix in ('.trace', '.frames', '.states', '.copies', '.guards'))
    command = [args.qemu, '-accel', 'tcg', '-machine', board, '-cpu', 'max', '-m', '128M',
        '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', record['image'], '-d', 'int', '-D', str(trace),
        '-chardev', 'file,id=capture,path=' + str(frames), '-device', 'isa-debugcon,iobase=0xe9,chardev=capture',
        '-chardev', 'file,id=states,path=' + str(states), '-device', 'isa-debugcon,iobase=0xe8,chardev=states',
        '-chardev', 'file,id=copies,path=' + str(copies), '-device', 'isa-debugcon,iobase=0xe7,chardev=copies',
        '-chardev', 'file,id=guards,path=' + str(guards), '-device', 'isa-debugcon,iobase=0xe6,chardev=guards']
    process = subprocess.run(command, capture_output=True, timeout=30)
    (out / (stem + '.log')).write_bytes(process.stdout); (out / (stem + '.stderr')).write_bytes(process.stderr)
    (out / (stem + '.process.json')).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2) + '\n')
    assert not process.stderr
    captured = capture_records(frames.read_bytes(), record, prepared)
    io, differences = check_io(pio.io_records(states.read_bytes()), copy_records(copies.read_bytes()), guards.read_bytes(), captured, record, prepared, table)
    lines = process.stdout.splitlines(); events = pio.raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == captured['raw_captures']
    assert lines.count(pio.raw.old_single.PUBLISH) == 1 and lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == 5
    if case == 'ok':
        assert process.returncode == 45 and not events and not differences and captured['raw_captures'] == 71
        assert lines.count(pio.raw.old_single.SUCCESS) == 1
        assert {row['raw_nr'] for row in io if row['after_actual_exec']} == {HIGH | n for n in (0, 1, 17, 18)}
        assert all(row['normalization_differing_offsets'] == ([4, 5, 6, 7] if row['after_actual_exec'] else []) for row in io)
        status = 'PASS'
    else:
        assert process.returncode == 35 and len(events) == 1 and captured['raw_captures'] == 48
        event = events[0]
        assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'], event['rsp']) == (
            6, 0, 3, 0x43, prepared['tables']['parent']['exec_bad'], 0x602000)
        assert lines.count(b'HIA GUEST OPEN USER MISMATCH') == 1 and differences == [47]
        status = 'DETECTED'
    msrs = pio.raw.raw_capture.msr_snapshot({'expected_lstar': table['native_vfs_syscall_dispatch'] + pio.raw.raw_capture.HIGH}, process.stdout.decode())
    assert verify_linked(record, prepared) == record['binding']
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
        raw_captures=captured['raw_captures'], native_copy_calls=len(io), native_linux_io_calls=len(io),
        raw_high32_calls=sum(row['after_actual_exec'] for row in io), raw_evidence=captured,
        io_records=io, events=events, msrs=msrs, first_production_model_disagreement=differences[0] if differences else None,
        frames_sha256=sha(frames.read_bytes()), states_sha256=sha(states.read_bytes()), copies_sha256=sha(copies.read_bytes()),
        guards_sha256=sha(guards.read_bytes()),
        trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False); Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    identity = dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
        capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir),
        views=build.strict.bootstrap.validate_compiler(args.link_views_compiler_dir))
    execution = pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
    report = dict(schema='heptakernel.native-linux-vfs-io-guest.v1', status='FAIL', inputs=inputs,
        toolchains=identity, execution_tools=execution, builds=[], observations=[], full_linux_acceptance='HOLD',
        all_target_code_hia=False, general_faultable_user_copy=False, original_raw_capture_preserved=True,
        raw_io_syscall_high_bits=HIGH)
    try:
        report['original_raw_guard_refusal'] = pio.raw.guard_refusal(out)
        derivations = derive(out); report['fixture_derivations'] = derivations
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config, production = compile_base(args, out); report['native_entry'] = config
        report['production_bundle'] = production; report['copy_host_checks'] = copy_host_checks(production)
        for case in CASES:
            prepared = prepare(case); control = compile_control(args, out, case, production)
            record = link(out, prepared, base, config, production, control); report['builds'].append(record)
            if case == 'ok': report['linux_reference'] = pio.linux_reference(prepared['payloads']['parent'], out / 'linux-reference.json')
            for board in ('pc', 'q35'):
                observed = observe(args, out, record, prepared, board); report['observations'].append(observed)
                print(case + '/' + board + ': native raw Linux-number I/O after actual exec ' + observed['status'], flush=True)
        altered = {row['path']: row['after_sha256'] for row in derivations}
        for name, digest in inputs.items(): assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
            capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir),
            views=build.strict.bootstrap.validate_compiler(args.link_views_compiler_dir))
        assert execution == pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positives = [row for row in report['observations'] if row['case'] == 'ok']
        report.update(status='PASS', all_inputs_reread=True, guest_runs=len(report['observations']),
            actual_exec_publications=len(report['observations']), positive_raw_captures=sum(row['raw_captures'] for row in positives),
            positive_native_copy_calls=sum(row['native_copy_calls'] for row in positives),
            positive_native_linux_io_calls=sum(row['native_linux_io_calls'] for row in positives),
            positive_raw_high32_calls=sum(row['raw_high32_calls'] for row in positives))
    except BaseException as error:
        report['failure'] = dict(type=type(error).__name__, detail=str(error)); raise
    finally: (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir', 'link-views-compiler-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--qemu', required=True); parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    for name in ('compiler', 'kernel_compiler_dir', 'capture_compiler_dir', 'link_views_compiler_dir'):
        setattr(args, name, getattr(args, name).resolve())
    if args.workspace_worker: report = worker(args)
    else:
        out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False); workspace = out / 'workspace'; workspace.mkdir(); inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items(): assert sha((workspace / name).read_bytes()) == digest, name
        command = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_linux_vfs_io.py'), '--workspace-worker',
            '--compiler', str(args.compiler), '--kernel-compiler-dir', str(args.kernel_compiler_dir),
            '--capture-compiler-dir', str(args.capture_compiler_dir), '--link-views-compiler-dir', str(args.link_views_compiler_dir),
            '--qemu', args.qemu, '--output', str(out / 'run')]
        if args.qemu_binary: command += ['--qemu-binary', str(args.qemu_binary.resolve())]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / 'run/report.json').read_bytes()); assert report['inputs'] == inputs
        for name, digest in inputs.items(): assert sha((ROOT / name).read_bytes()) == digest, ('live input changed', name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    keys = ('status', 'guest_runs', 'positive_raw_captures', 'positive_native_copy_calls', 'positive_native_linux_io_calls', 'positive_raw_high32_calls')
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == '__main__':
    main()
