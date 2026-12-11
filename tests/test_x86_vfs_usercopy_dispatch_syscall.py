#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mapped CPL3 syscalls through the separately qualified native HIA dispatcher.

The original native capture, frame adapter, read/write bodies, copier and six
ordinary providers remain unchanged. Assembly marshals the three resident
views into one unconditional native call. HIA selects full-u64 0/1 or ENOSYS;
this is not the separate Linux low32 normalization or task-ownership contract.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as kernel_bootstrap
import bootstrap_hia_syscall_capture as capture_bootstrap
import bootstrap_hia_user_frame as frame_bootstrap
import build_hia_vfs_usercopy_dispatch as builder
import kernel_views_dispatch_contract as contract
import test_x86_usercopy_vfs as base
import usercopy_dispatch_syscall_support as support
from hia_object_snapshot import sealed_objects, verify_originals
from hia_view_prelink24 import load_gate
from test_guest_native_syscall_setup import bind, compile_object, run, sha
from test_x86_pf_user import events

FIXTURE = ROOT / 'tests/fixtures/x86_vfs_usercopy_dispatch_syscall.S'
LINKER = ROOT / 'tests/fixtures/x86_vfs_usercopy_syscall.ld'
PRESERVED_SYSCALL = tuple(ROOT / name for name in (
    'tests/fixtures/x86_vfs_usercopy_syscall.S',
    'tests/test_x86_vfs_usercopy_syscall.py', 'tests/usercopy_syscall_support.py'))
SOURCES = dict(capture=ROOT / 'src/x86_native_syscall_dispatch.hepta',
               setup=ROOT / 'src/x86_syscall_setup.hepta',
               gs=ROOT / 'src/x86_vfs_syscall_gs.hepta',
               adapter=ROOT / 'src/x86_vfs_syscall_frame.hepta')
HIGH = 0xFFFF800000000000
GUARD = 0xA5A5A5A5A5A5A5A5
CALLEE = (0x1011121314151617, 0x2021222324252627, 0x3031323334353637,
          0x4041424344454647, 0x5051525354555657, 0x6061626364656667)


def modules(output, args):
    output.mkdir()
    specifications = (
        ('capture', args.capture_compiler_dir / 'compiler-rebuilt-2', SOURCES['capture'].read_bytes(),
         'native_syscall_capture'),
        ('setup', args.kernel_compiler_dir / 'compiler-rebuilt-2', SOURCES['setup'].read_bytes(),
         'native_syscall_setup'),
        ('gs', args.kernel_compiler_dir / 'compiler-rebuilt-2', SOURCES['gs'].read_bytes(),
         'native_vfs_syscall_gs'),
        ('adapter', args.core_compiler, SOURCES['adapter'].read_bytes(), 'native_vfs_syscall_frame'),
        ('enter', args.user_frame_compiler_dir / 'compiler-rebuilt-2',
         frame_bootstrap.load_overlay().program(), 'native_enter_user'),
    )
    result = {name: compile_object(exe, source, output / name, alias=alias)
              for name, exe, source, alias in specifications}
    for name, lock in (('capture', capture_bootstrap.LOCK), ('enter', frame_bootstrap.LOCK)):
        assert result[name]['native_text_sha256'] == json.loads(lock.read_bytes())['terminal_text_sha256']
    return result


def executable_binding(elf, image):
    """Check all allocated executable sections survive the ELF32 conversion."""
    result, previous = {}, None
    for kind, path in (('elf64', elf), ('elf32', image)):
        raw = Path(path).read_bytes()
        layout = base.image_layout(raw)
        executable, receipts = {}, {}
        for section in layout['sections']:
            if section['type'] != 1 or section['flags'] & 6 != 6:
                continue
            payload = raw[section['offset']:section['offset'] + section['bytes']]
            assert len(payload) == section['bytes']
            executable[section['name']] = (section['address'], payload)
            start, end = section['address'], section['address'] + section['bytes']
            segments = [row for row in layout['segments']
                        if row['address'] <= start and end <= row['address'] + row['file_bytes']]
            assert len(segments) == 1, ('executable LOAD coverage', kind, section['name'])
            segment = segments[0]
            assert segment['flags'] == 5 and segment['physical'] == segment['address']
            assert segment['offset'] + start - segment['address'] == section['offset']
            receipts[section['name']] = dict(address=start, bytes=len(payload), sha256=sha(payload),
                                             section_index=section['index'], file_offset=section['offset'],
                                             segment_index=segment['index'], load_address=start,
                                             identity_file_backed_rx_mapping=True)
        assert set(executable) == {'.text', '.user'}
        if previous is not None:
            assert executable == previous
        previous = executable
        result[kind] = receipts
    return result


def dispatch_call_binding(elf, image, symbols):
    """Independently decode the one real assembly CALL in both loaded images."""
    site, continuation, target = (symbols[name] for name in
        ('dispatch_call_site', 'dispatch_call_return', 'native_vfs_usercopy_dispatch'))
    assert continuation == site + 5
    result = {}
    for kind, path in (('elf64', elf), ('elf32', image)):
        raw = Path(path).read_bytes()
        text = next(row for row in base.image_layout(raw)['sections'] if row['name'] == '.text')
        offset = site - text['address']
        assert 0 <= offset and offset + 5 <= text['bytes']
        code = raw[text['offset'] + offset:text['offset'] + offset + 5]
        assert code[0] == 0xE8 and continuation + struct.unpack_from('<i', code, 1)[0] == target
        result[kind] = dict(call_site=site, continuation=continuation,
                            target=target, bytes_hex=code.hex(), sha256=sha(code))
    assert result['elf64'] == result['elf32']
    return result


def privileged_metadata_binding(elf, image, object_bytes):
    """Bind the separate privilege metadata to each actual loader image."""
    expected = contract.elf(object_bytes)['sections']['.hia.kabi']['data']
    result = {}
    for kind, path in (('elf64', elf), ('elf32', image)):
        raw = Path(path).read_bytes()
        sections = [row for row in base.image_layout(raw)['sections'] if row['name'] == '.hia.kabi']
        assert len(sections) == 1
        section = sections[0]
        assert section['type'] == 1 and section['flags'] == 0
        actual = raw[section['offset']:section['offset'] + section['bytes']]
        assert actual == expected
        result[kind] = dict(section='.hia.kabi', bytes=len(actual), sha256=sha(actual),
                            file_offset=section['offset'], privilege_metadata_unchanged=True)
    return result


def build(directory, fixture_inputs, case, graph, entry, gate, gate_receipt):
    directory.mkdir(parents=True, exist_ok=False)
    observer, elf, image = (directory / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
    defines = dict(SC_SOURCE=case['source'], SC_DESTINATION=case['destination'], SC_COUNT=case['count'],
                   SC_UNSUPPORTED=hex(case['calls'][2]['nr']))
    command = ['cc', '-m64', '-c', '-nostdlib', '-fno-pie',
               *(f'-D{key}={value}' for key, value in defines.items()),
               '-Wa,-I,' + str(fixture_inputs), str(FIXTURE), '-o', str(observer)]
    run(*command)
    assembly = run('objdump', '-dr', observer).decode()
    (directory / 'observer.disassembly').write_text(assembly)
    assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?)\s*$', assembly, re.M)
    assert len(re.findall(r'\bsyscall\s*$', assembly, re.M)) == 3
    expected_imports = {row['symbol'] for row in entry.values()} | {
        'native_usercopy', 'native_vfs_usercopy_dispatch'}
    assert {line.split()[-1] for line in run('nm', '-u', observer).decode().splitlines()} == expected_imports
    # The only assembly call to rawcopy queries its installed handler.
    assert len(re.findall(r'\bR_X86_64_PLT32\s+native_usercopy-', assembly)) == 1
    assert len(re.findall(r'\bR_X86_64_PLT32\s+native_vfs_usercopy_dispatch-', assembly)) == 1
    assert 'native_vfs_read_usercopy' not in assembly and 'native_vfs_write_usercopy' not in assembly
    entry_paths = [row['object'] for row in entry.values()]
    entry_hashes = [row['object_sha256'] for row in entry.values()]
    with sealed_objects([observer], [sha(observer.read_bytes())]) as boot, \
            sealed_objects(graph['object_paths'], graph['object_sha256']) as native, \
            sealed_objects(entry_paths, entry_hashes) as transition:
        admission = builder.admit_snapshot(directory, native, graph['vfs'], graph['coordinator'],
                                            graph['usercopy'], gate, gate_receipt)
        link = ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', str(LINKER),
                '-o', str(elf), *map(str, boot['paths']), *map(str, native['paths']),
                *map(str, transition['paths'])]
        result = subprocess.run(link, capture_output=True, timeout=60,
                                pass_fds=boot['descriptors'] + native['descriptors'] + transition['descriptors'])
        (directory / 'link.stdout').write_bytes(result.stdout)
        (directory / 'link.stderr').write_bytes(result.stderr)
        assert result.returncode == 0, result.stderr
        ordinary = base.bundle_binding(elf, graph['vfs'], native['payloads'][:6])
        coordinator = contract.linked_binding(native['payloads'][6], elf)
        verify_originals(graph['object_paths'], native['payloads'])
        verify_originals(entry_paths, transition['payloads'])
        verify_originals([observer], boot['payloads'])
    assert not run('nm', '-u', elf).strip()
    run('objcopy', '-O', 'elf32-i386', elf, image)
    raw_objects = dict(entry, usercopy=graph['usercopy'])
    symbols = bind(elf, image, raw_objects)
    executable = executable_binding(elf, image)
    extents = {name: (symbols[name], size) for name, size in (
        ('pml4', 4096), ('pdpt', 4096), ('kernel_pd', 4096), ('copy_pt', 4096),
        ('user_pd', 4096), ('user_pt', 4096), ('idt', 4096), ('tss', 104),
        ('boot_stack', 16384), ('fault_stack', 16384), ('syscall_stack', 262144),
        ('user_first', 8192), ('user_stack', 4096), ('user_results', 4096),
        ('gs_descriptor', 16), ('initial_frame', 160), ('observed_frame', 160),
        ('raw_before', 160), ('captured_frame', 8), ('adapter_request', 16),
        ('capture_count', 8), ('dispatch_count', 8), ('dispatch_return_count', 8),
        ('context', 256), ('metadata', 256), ('request', 136), ('stage', 4096), ('state', 9024))}
    ordered = sorted((start, start + size, name) for name, (start, size) in extents.items())
    assert all(0x100000 <= start < end <= 0x400000 for start, end, _ in ordered)
    assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))
    for section in executable['elf64'].values():
        start, end = section['address'], section['address'] + section['bytes']
        assert all(high <= start or end <= low for low, high, _ in ordered)
    for name in ('pml4', 'pdpt', 'kernel_pd', 'copy_pt', 'user_pd', 'user_pt', 'idt',
                 'user_first', 'user_second', 'user_stack', 'user_results', 'user_page'):
        assert symbols[name] % 4096 == 0, name
    assert symbols['user_second'] == symbols['user_first'] + 4096
    assert symbols['gs_descriptor'] % 16 == 0
    for label, size in (('boot', 16384), ('fault', 16384), ('syscall', 262144)):
        assert symbols[label + '_top'] - symbols[label + '_stack'] == size
        assert symbols[label + '_top'] % 16 == 0
    for key, size in (('request', 136), ('stage', 4096), ('state', 9024)):
        assert symbols[key + '_guard'] + 8 == symbols[key]
        assert symbols[key + '_end_guard'] == symbols[key] + size
    inputs = {key: dict(path=str(fixture_inputs / (key + '.bin')), bytes=len(case[key]), sha256=sha(case[key]))
              for key in support.vfs.ROOT_KEYS}
    initial = base.initial_root_binding(elf, image, symbols, inputs)
    return_rips = [support.USER_CODE + symbols['user_return_' + str(i)] - symbols['user_page'] for i in range(3)]
    binding = dict(elf=str(elf), image=str(image), elf_sha256=sha(elf.read_bytes()),
                   image_sha256=sha(image.read_bytes()), observer_sha256=sha(observer.read_bytes()),
                   symbols=symbols, extents=extents, graph=graph, raw_objects=raw_objects,
                   ordinary_binding=ordinary, coordinator_binding=coordinator,
                   executable_binding=executable, initial_root_binding=initial, fixture_inputs=inputs,
                   dispatch_call_binding=dispatch_call_binding(elf, image, symbols),
                   privileged_metadata_binding=privileged_metadata_binding(elf, image, native['payloads'][6]),
                   admission=admission, return_rips=return_rips, compile_command=command,
                   entry_sealed_sha256=entry_hashes, assembly_syscall_sites=3,
                   assembly_swaps_or_returns=0, assembly_bridge_routes_numbers=[],
                   unconditional_assembly_dispatch_call_sites=1,
                   syscall_number_routing_hia=True, raw_selector_bits=64,
                   linux_low32_normalization=False, assembly_frame_view_marshaling=True,
                   assembly_admission_copy_prefix_commit=False, unsupported_result=-38,
                   native_text_disjoint_from_resident_data=True)
    (directory / 'build.json').write_text(json.dumps(binding, indent=2, sort_keys=True) + '\n')
    return binding


def verify_linked(binding):
    elf, image, graph = Path(binding['elf']), Path(binding['image']), binding['graph']
    assert sha(elf.read_bytes()) == binding['elf_sha256'] and sha(image.read_bytes()) == binding['image_sha256']
    assert bind(elf, image, binding['raw_objects']) == binding['symbols']
    assert base.bundle_binding(elf, graph['vfs']) == binding['ordinary_binding']
    assert contract.linked_binding(Path(graph['coordinator']['path']).read_bytes(), elf) == binding['coordinator_binding']
    assert executable_binding(elf, image) == binding['executable_binding']
    assert dispatch_call_binding(elf, image, binding['symbols']) == binding['dispatch_call_binding']
    assert privileged_metadata_binding(elf, image, Path(graph['coordinator']['path']).read_bytes()) == binding['privileged_metadata_binding']
    assert base.initial_root_binding(elf, image, binding['symbols'], binding['fixture_inputs']) == binding['initial_root_binding']


def decode(raw):
    assert raw[:5] == b'UDS01', raw[:80]
    at, calls = 5, []
    def take(count):
        nonlocal at
        result = raw[at:at + count]
        assert len(result) == count
        at += count
        return result
    for _ in range(3):
        assert take(1) == b'C'
        calls.append({key: take(size) for key, size in (
            ('context', 256), ('raw_before', 160), ('raw_after', 160),
            ('request', 136), ('stage', 4096), ('state', 9024), ('user', 8192))})
    assert take(1) == b'F'
    final = {key: take(size) for key, size in (
        ('metadata', 256), ('user_results', 4096), ('observed_frame', 160), ('guards', 96))}
    assert at == len(raw)
    return dict(calls=calls, **final)


def observe(qemu, directory, board, binding):
    verify_linked(binding)
    frames, trace = directory / (board + '.frames'), directory / (board + '.trace')
    command = [str(qemu), '-accel', 'tcg', '-machine', board, '-cpu', 'qemu64', '-m', '64',
               '-nodefaults', '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot',
               '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-debugcon', 'file:' + str(frames),
               '-kernel', binding['image'], '-d', 'int', '-D', str(trace)]
    process = dict(command=command, timeout=False)
    try:
        result = subprocess.run(command, capture_output=True, timeout=30)
        process['exit'] = result.returncode
        (directory / (board + '.stdout')).write_bytes(result.stdout)
        (directory / (board + '.stderr')).write_bytes(result.stderr)
    except subprocess.TimeoutExpired as error:
        process.update(exit=None, timeout=True)
        (directory / (board + '.stdout')).write_bytes(error.stdout or b'')
        (directory / (board + '.stderr')).write_bytes(error.stderr or b'')
        raise
    finally:
        (directory / (board + '.process.json')).write_text(json.dumps(process, indent=2) + '\n')
    assert process['exit'] == 33, process
    verify_linked(binding)
    return dict(process=process, data=decode(frames.read_bytes()), events=events(trace.read_text()),
                frames_sha256=sha(frames.read_bytes()), trace_sha256=sha(trace.read_bytes()))


def verify(actual, case, binding, pf_offset):
    data, symbols = actual['data'], binding['symbols']
    wanted = support.expected(case, binding['return_rips'])
    top, descriptor = symbols['syscall_top'], symbols['gs_descriptor']
    summaries = []
    for index, (observed, expected) in enumerate(zip(data['calls'], wanted)):
        for key in ('raw_before', 'raw_after', *support.vfs.ROOT_KEYS):
            assert observed[key] == expected[key], (case['name'], index, 'complete bytes', key)
        context = struct.unpack('<32Q', observed['context'])
        assert context[:4] == (index, top - 160, top - 168, top - 224)
        assert context[4] & 0x600 == 0 and context[15] & 0x600 == 0
        assert context[5:10] == (descriptor, 0, top, 8, 0x10)
        assert context[10:15] == (index + 1, 0, expected['result'], 0, top)
        assert context[16:18] == (descriptor, 0) and context[18:24] == CALLEE
        assert context[24] == top - 224 and context[25] == 0
        assert context[26:28] == (index + 1, index + 1)
        assert context[28:] == (symbols['native_vfs_usercopy_dispatch'], symbols['dispatch_call_return'],
                               top - 224, top - 224)
        assert data['user_results'][index * 160:(index + 1) * 160] == expected['user_registers'], (
            case['name'], index, 'actual CPL3 register return')
        unsupported = expected['nr'] not in (0, 1)
        if unsupported:
            assert index == 2 and expected['result'] == support.U64 - 37
            assert observed['request'][128:] == support.vfs.words(support.vfs.CONTEXT_SEED)
            assert all(observed[key] == data['calls'][index - 1][key] for key in ('stage', 'state', 'user'))
        summaries.append(dict(index=index, syscall=expected['nr'], result=expected['signed_result'],
                              full_u64_result=expected['result'], admitted=expected['admission'],
                              completed_dispatch_call=True, read_write_request=expected['read_write_request'],
                              unsupported_result=unsupported,
                              unsupported_preserved_roots=True if unsupported else None,
                              ofd_cursors=expected['ofd_cursors'], inode_size=expected['inode_size'],
                              raw_before_sha256=sha(observed['raw_before']),
                              raw_after_sha256=sha(observed['raw_after']),
                              complete_roots={key: dict(bytes=len(observed[key]), sha256=sha(observed[key]))
                                              for key in support.vfs.ROOT_KEYS},
                              context=list(context)))
    user_result = b''.join(row['user_registers'] for row in wanted) + bytes(32) + support.vfs.words(3) + bytes(3576)
    assert len(user_result) == 4096 and data['user_results'] == user_result
    assert data['guards'] == support.vfs.words(*([GUARD] * 12))
    meta = struct.unpack('<32Q', data['metadata'])
    assert meta[:8] == (128, 0, 0, 0x18, 0, 0, descriptor, 0x3B)
    assert meta[8:12] == (0x30000800000000, 0x47700, HIGH + symbols['native_syscall_capture'], 0xD01)
    assert meta[12] & 0x80010000 == 0x80010000 and meta[13] == symbols['pml4']
    assert meta[14] & 0x20 and not meta[14] & 0x211000
    for at, name, permission in ((15, 'user_first', (1 << 63) | 7),
                                 (16, 'user_second', (1 << 63) | 7),
                                 (17, 'user_page', 5), (18, 'user_results', (1 << 63) | 7),
                                 (19, 'user_stack', (1 << 63) | 7)):
        assert meta[at] & ~0x60 == symbols[name] | permission, (name, hex(meta[at]))
    completed_rip = support.USER_CODE + symbols['user_complete_after'] - symbols['user_page']
    assert meta[20:] == (3, 3, 3, 0, 0, symbols['native_usercopy'] + pf_offset,
                         top, symbols['syscall_callback'], top, completed_rip, symbols['syscall_stack'], 0)
    observed_frame = struct.unpack('<20Q', data['observed_frame'])
    assert observed_frame[15:] == (completed_rip, 0x43, 0x202, support.USER_STACK_TOP, 0x3B)
    completed_frame = support.vfs.with_word(wanted[-1]['raw_after'], 112, 0x3B)
    completed_frame = support.vfs.with_word(completed_frame, 120, completed_rip)
    assert data['observed_frame'] == completed_frame, 'complete observer frame differs from user sequence'
    hardware = actual['events']
    assert len(hardware) == 1, ('unexpected hardware event', hardware)
    event = hardware[0]
    user_int = support.USER_CODE + symbols['user_complete'] - symbols['user_page']
    assert (event['vector'], event['software'], event['cpl'], event['cs'], event['error'], event['rip']) == (
        128, True, 3, 0x43, 0, user_int)
    assert event['cr2'] == 0 and event['cr3'] == symbols['pml4'] and event['rflags'] == 0x202
    assert tuple(event['registers'][name] for name in support.RAW_ORDER) == observed_frame[:15]
    assert event['registers']['rsp'] == support.USER_STACK_TOP
    return dict(calls=summaries, metadata=list(meta), native_capture_calls=3,
                completed_native_dispatch_calls=3, dispatch_call_attempts=3,
                read_write_requests=2, unsupported_results=1, completed_cpl3_returns=3,
                completion_observer_software_events=1, data_copy_page_faults=0,
                complete_roots_checked_after_every_call=True,
                all_user_gprs_rsp_flags_selectors_checked=True,
                descriptor_stack_and_gs_restored=True, only_captured_rax_changed=True,
                bound_unconditional_call_and_completed_return_witness=True,
                internal_read_write_entry_counts_measured=False,
                raw_selector_bits=64, linux_low32_normalization=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'usercopy-compiler-dir', 'views-compiler-dir',
                 'subviews-compiler-dir', 'core-compiler', 'capture-compiler-dir',
                 'kernel-compiler-dir', 'user-frame-compiler-dir', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--board', action='append', choices=('pc', 'q35'), default=[])
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-usercopy-dispatch-syscall.v1', status='FAIL',
                  original_native_bodies_and_imports_unchanged=True, full_linux_acceptance='HOLD',
                  real_cpl3_syscall_entry_return=True, fully_native_callback_router=False,
                  syscall_number_routing_hia=True, assembly_callback_routing=False,
                  assembly_frame_view_marshaling=True, assembly_admission_copy_prefix_commit=False,
                  raw_selector_bits=64, linux_low32_normalization=False,
                  internal_read_write_entry_counts_measured=False,
                  generic_process_ownership_qualified=False, syscall_fault_recovery_qualified=False,
                  general_native_privileged_linker_qualified=False,
                  development_filtered=bool(args.case or args.board), cases=[],
                  required_preconditions=[
                      'one BSP, synchronous callback, IF0 and DF0 during kernel calls',
                      'separate trusted GS descriptor and exclusively owned 262144-byte callback stack',
                      'stable resident request136, stage4096 and state9024 roots, pairwise physically disjoint',
                      'two precreated descriptors with independent OFDs of one resident inode',
                      'two caller-owned mapped RW/US/NX user pages physically disjoint from resident kernel resources',
                      'supervisor aliases of those user backing pages exist only for fixture observation',
                      'user code, user stack and user observations separate from the copy window',
                      'four-level paging, CR0.WP set, SMAP/FSGSBASE/LA57 clear',
                      'no live kernel red-zone data, concurrent IRQ/NMI, scheduling or nested syscall',
                      'unchanged native capture guards, coordinator imports and copier admission'])
    retained = {}

    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')

    def remember_tree(directory):
        for path in sorted(Path(directory).rglob('*')):
            if path.is_file():
                value = sha(path.read_bytes())
                assert path not in retained or retained[path] == value, ('artifact changed', str(path))
                retained[path] = value

    try:
        rows = support.cases()
        assert set(args.case).issubset({row['name'] for row in rows})
        assert len(set(args.case)) == len(args.case) and len(set(args.board)) == len(args.board)
        selected = [row for row in rows if not args.case or row['name'] in args.case]
        boards = tuple(args.board) if args.board else ('pc', 'q35')
        qualifications = dict(capture=capture_bootstrap.validate_compiler(args.capture_compiler_dir),
                              kernel=kernel_bootstrap.validate_compiler(args.kernel_compiler_dir),
                              user_frame=frame_bootstrap.validate_compiler(args.user_frame_compiler_dir))
        paths = builder.input_paths() | {Path(__file__).resolve(), FIXTURE, LINKER, *SOURCES.values(),
                                         *PRESERVED_SYSCALL,
                                         Path(support.__file__).resolve(),
                                         ROOT / 'tools/hia_syscall_capture_overlay.py',
                                         ROOT / 'tools/hia_user_frame_overlay.py'}
        frozen = base.identities(paths)
        tools = {name: base.tool_identity(path) for name, path in (
            ('python', Path(sys.executable)), ('qemu_launcher', args.qemu), ('qemu_binary', args.qemu_binary),
            ('coordinator_compiler', args.compiler_dir / 'compiler-rebuilt-2'),
            ('usercopy_compiler', args.usercopy_compiler_dir / 'compiler-rebuilt-2'),
            ('capture_compiler', args.capture_compiler_dir / 'compiler-rebuilt-2'),
            ('kernel_compiler', args.kernel_compiler_dir / 'compiler-rebuilt-2'),
            ('user_frame_compiler', args.user_frame_compiler_dir / 'compiler-rebuilt-2'),
            ('views_compiler', args.views_compiler_dir / 'compiler-rebuilt-2'),
            ('subviews_compiler', args.subviews_compiler_dir / 'compiler-rebuilt-2'),
            ('core_compiler', args.core_compiler),
            *((name, Path(shutil.which(name))) for name in ('cc', 'as', 'ld', 'objcopy', 'objdump', 'nm')))}
        assert args.qemu_binary.read_bytes()[:4] == b'\x7fELF'
        report.update(source_inputs=frozen, tools=tools, entry_qualifications=qualifications,
                      qemu_version=run(args.qemu, '--version').decode().strip(),
                      selected_cases=[row['name'] for row in selected], boards=boards,
                      fixture_manifest=support.manifest(rows))
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        remember_tree(output / 'inputs')
        fixtures = output / 'fixtures'
        assert support.write_fixtures(fixtures, rows) == support.manifest(rows)
        remember_tree(fixtures)
        save()
        graph = builder.build_bundle(args.compiler_dir, args.usercopy_compiler_dir, args.views_compiler_dir,
                                     args.subviews_compiler_dir, args.core_compiler, output / 'native-graph')
        report['native_graph'] = graph
        assert all(frozen.get(name) == value for name, value in graph['source_inputs'].items())
        remember_tree(output / 'native-graph')
        entry = modules(output / 'native-entry', args)
        report['native_entry_objects'] = entry
        remember_tree(output / 'native-entry')
        pf_offset = json.loads((args.usercopy_compiler_dir / 'report.json').read_bytes())['usercopy']['offsets']['pf']
        report['native_pf_offset'] = pf_offset
        gate_dir = output / 'guest-gate'
        gate_dir.mkdir()
        library, gate, gate_receipt = load_gate(gate_dir, args.core_compiler)
        remember_tree(gate_dir)
        bindings = []
        for case in selected:
            directory = output / 'guests' / case['name']
            binding = build(directory, fixtures / case['name'], case, graph, entry, gate, gate_receipt)
            bindings.append(binding)
            expected = support.expected(case, binding['return_rips'])
            for row in expected:
                destination = directory / 'expected' / str(row['index'])
                destination.mkdir(parents=True)
                for key, value in row.items():
                    if isinstance(value, bytes):
                        (destination / (key + '.bin')).write_bytes(value)
            remember_tree(directory)
            for board in boards:
                actual = observe(args.qemu, directory, board, binding)
                checked = verify(actual, case, binding, pf_offset)
                row = dict(name=case['name'], board=board, status='PASS', checks=checked,
                           hardware_events=actual['events'], process=actual['process'],
                           frames_sha256=actual['frames_sha256'], trace_sha256=actual['trace_sha256'],
                           image_sha256=binding['image_sha256'], elf_sha256=binding['elf_sha256'],
                           user_results_sha256=sha(actual['data']['user_results']))
                (directory / (board + '.observation.json')).write_text(json.dumps(row, indent=2, sort_keys=True) + '\n')
                remember_tree(directory)
                report['cases'].append(row)
                save()
                print(json.dumps(dict(case=case['name'], board=board, status='PASS',
                                      results=[call['result'] for call in checked['calls']],
                                      native_captures=3, completed_native_dispatch_calls=3)), flush=True)
        executions = len(selected) * len(boards)
        counts = dict(cases=len(selected), guest_executions=executions,
                      native_capture_calls=3 * executions, completed_cpl3_returns=3 * executions,
                      completed_native_dispatch_calls=3 * executions, dispatch_call_attempts=3 * executions,
                      read_write_requests=2 * executions, unsupported_results=executions,
                      completion_observer_software_events=executions, data_copy_page_faults=0,
                      complete_root_bytes_per_call=21448, ordinary_objects=6,
                      separately_qualified_transition_objects=5, privileged_dispatch_and_copy_objects=2)
        assert len(report['cases']) == executions
        if not report['development_filtered']:
            assert (executions, counts['native_capture_calls'], counts['completed_native_dispatch_calls']) == (16, 48, 48)
        assert frozen == base.identities(paths)
        assert tools == {name: base.tool_identity(row['path']) for name, row in tools.items()}
        assert qualifications == dict(capture=capture_bootstrap.validate_compiler(args.capture_compiler_dir),
                                      kernel=kernel_bootstrap.validate_compiler(args.kernel_compiler_dir),
                                      user_frame=frame_bootstrap.validate_compiler(args.user_frame_compiler_dir))
        assert graph['qualifications']['coordinator'] == builder.bootstrap.validate_compiler(args.compiler_dir)
        assert graph['qualifications']['usercopy'] == builder.raw_bootstrap.validate_compiler(args.usercopy_compiler_dir)
        for case in rows:
            for key in support.vfs.ROOT_KEYS:
                assert (fixtures / case['name'] / (key + '.bin')).read_bytes() == case[key]
        for binding in bindings:
            verify_linked(binding)
        for path, value in retained.items():
            assert sha(path.read_bytes()) == value
        report.update(status='PASS', full_campaign=not report['development_filtered'], counts=counts,
                      all_source_tool_and_artifact_inputs_reread=True,
                      artifacts={str(path.relative_to(output)): value for path, value in sorted(retained.items())})
        print(json.dumps(dict(status='PASS', full_campaign=report['full_campaign'], **counts)), flush=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
