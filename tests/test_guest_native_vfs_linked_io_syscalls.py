#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual exec and full byte receipts for one cross-object HIA I/O router."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools'), str(ROOT)]
import build_hia_vfs_linked_io as linked
import test_guest_native_vfs_exec_pio_syscalls as prior
import test_guest_native_vfs_exec_io_syscalls as sequential_guest
import vfs_linked_io_scenario as scenario
from bootstrap_hia_link_views import validate_compiler as validate_views
from test_x86_vfs_exec_io_syscalls import mutations as sequential_mutations
from test_x86_vfs_exec_pio_syscalls import mutations as positional_mutations
from vfs_scalar_syscall_support import bodies
from hia_link_scalar_support import elf as parse_elf
from build_guest_open import run, sha, symbols

raw = prior.raw
OBSERVER = 'tests/fixtures/vfs_linked_io_observer.S'
FAULTS = 'tests/fixtures/vfs_linked_io_faults.inc.S'
ROUTER = 'src/x86_vfs_linked_io_dispatch.hepta'
SEQUENTIAL = 'src/x86_vfs_exec_io_syscalls.hepta'
POSITIONAL = 'src/x86_vfs_exec_pio_syscalls.hepta'
CASES = {
    'ok': (None, None),
    'high-number': (None, None),
    'bad-canary': ('bad-canary', None),
    'bad-pin': ('bad-pin', None),
    'bad-pin-unchecked': ('bad-pin', 'skip-pio-pin'),
    'active-writer': ('active-writer', None),
    'active-writer-unchecked': ('active-writer', 'skip-pio-writer'),
    'seq-bad-pin': ('seq-bad-pin', None),
    'seq-bad-pin-unchecked': ('seq-bad-pin', 'skip-seq-pin'),
    'seq-active-writer': ('seq-active-writer', None),
    'seq-active-writer-unchecked': ('seq-active-writer', 'skip-seq-writer'),
    **{name: (None, name) for name in scenario.CONTROL_END},
}
BRIDGE = '''gopen_io:
gopen_linked_io:
    /* NON-HIA ABI transport only. HIA selects read/write/pread/pwrite or
     * unsupported-number refusal from the complete captured request. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    leaq gopen_state(%rip), %r8
    movl $9024, %r9d
    call native_vfs_linked_io_dispatch
    movslq %eax, %rax
    jmp gopen_dispatch_return

'''


def frozen():
    names = set(prior.frozen())
    names.update((OBSERVER, FAULTS, ROUTER, SEQUENTIAL, POSITIONAL, scenario.PROGRAM,
                  'tests/vfs_linked_io_scenario.py',
                  'tests/test_guest_native_vfs_linked_io_syscalls.py',
                  'tools/build_hia_vfs_linked_io.py',
                  'src/hia_view_prelink.hepta',
                  'compatibility/hia-link-views-toolchain-lock.json',
                  'compatibility/hia-toolchain-lock.json'))
    for name in ('Makefile', 'tools/vfs_linked_io.mk', '.github/workflows/native-vfs-linked-io.yml'):
        if (ROOT/name).exists():
            names.add(name)
    return {name: sha((ROOT/name).read_bytes()) for name in sorted(names)}


def derive(out):
    # Reuse only the established raw-capture, selected-frame and exact-canary
    # derivations. All mutations below occur in the isolated worker copy.
    original_scenario, original_bridge = prior.scenario, prior.BRIDGE
    try:
        prior.scenario = scenario
        prior.BRIDGE = 'gopen_pio:\n    jmp gopen_linked_io\n\n'
        records = prior.derive(out)
    finally:
        prior.scenario, prior.BRIDGE = original_scenario, original_bridge

    def replace(before, after, reason):
        name = 'arch/x86_64/vfs_guest_open.inc.S'
        path = ROOT/name
        assert path.read_bytes() == before
        directory = out/'linked-derivations'/str(len(records))
        old, new = directory/'original'/name, directory/'derived'/name
        old.parent.mkdir(parents=True, exist_ok=True)
        new.parent.mkdir(parents=True, exist_ok=True)
        old.write_bytes(before)
        new.write_bytes(after)
        path.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(old), derived=str(new), reason=reason))

    path = ROOT/'arch/x86_64/vfs_guest_open.inc.S'
    before = path.read_bytes()
    start = before.index(b'gopen_io:\n')
    end = before.index(b'#include "vfs_guest_open_otrunc.inc.S"', start)
    replace(before, before[:start]+BRIDGE.encode()+before[end:],
            'Replace the complete sequential assembly owner with one ABI-only call to the cross-object HIA router.')
    before = path.read_bytes()
    sequential = b'    cmpq $1, %rax\n    jbe gopen_io\n'
    positional = b'''#ifdef HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO
    cmpq $17, %rax
    je gopen_pio
    cmpq $18, %rax
    je gopen_pio
#endif
'''
    default = b'    movq $-38, %rax\ngopen_dispatch_return:\n'
    assert before.count(sequential) == before.count(positional) == before.count(default) == 1
    after = before.replace(sequential, b'').replace(positional, b'').replace(
        default, b'    jmp gopen_linked_io\ngopen_dispatch_return:\n')
    replace(before, after,
            'Remove all outer assembly selection for 0/1/17/18; known non-I/O operations retain their existing paths and all remaining numbers reach HIA.')
    before = path.read_bytes()
    old = b'#include "../../tests/fixtures/vfs_exec_pio_faults.inc.S"'
    assert before.count(old) == 1
    replace(before, before.replace(old, ('#include "../../'+FAULTS+'"').encode()),
            'Use explicit phase-scoped pin/writer fault controls for both providers; normal guests enable none.')
    return records


def program(case, fault):
    stem = Path('build/linked-io-program-'+case)
    flags = ['-DHEPTAKERNEL_LINKED_IO_'+fault.replace('-', '_').upper()+'=1'] if fault else []
    if case == 'high-number':
        flags.append('-DHEPTAKERNEL_LINKED_IO_HIGH_NUMBER=1')
    run('cc', *flags, '-c', '-m64', '-nostdlib', '-fno-pie',
        'tests/guest_file_exec_program.S', '-o', stem.with_suffix('.o'))
    linker = stem.with_suffix('.ld')
    linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    run('ld', '-T', linker, '-o', stem.with_suffix('.elf'), stem.with_suffix('.o'))
    image = raw.initial.elf_image(raw.text_section(stem.with_suffix('.elf'))[1])
    stem.with_suffix('.bin').write_bytes(image)
    table = symbols(stem.with_suffix('.elf'))
    sites = sorted((int(name.removeprefix('exec_site_')), address)
                   for name, address in table.items() if name.startswith('exec_site_'))
    assert len(sites) == 33
    for index, address in sites:
        assert image[address-0x400000:address-0x400000+2] == b'\x0f\x05'
        assert table['exec_return_'+str(index)] == address+2
    return image, table, sites


def prepare(case):
    fault, control = CASES[case]
    image, table, sites = program(case, fault)
    original_prefix = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.prefix
        old, total = raw.single_build.make_calls(image, table, sites)
    finally:
        raw.single_build.prefix = original_prefix
    high = case == 'high-number'
    assert old+scenario.suffix() == scenario.sequence(image)
    assert len(old) == 38 and total == 71
    normal = scenario.history(image, fault=fault, high_number=high)
    history = scenario.history(image, fault=fault, control=control, program_table=table, high_number=high)
    fault_phase = scenario.FIRST_SEQUENTIAL if fault and fault.startswith('seq-') else scenario.FIRST_PIO
    ordinary = scenario.history(image, high_number=high)
    state_before = ordinary[fault_phase]['before']
    obj = struct.unpack_from('<Q', state_before, 6*32+8)[0]
    mode_at = 384+48*(obj-1)+24
    assert struct.unpack_from('<Q', state_before, mode_at)[0] == 1
    expected = scenario.expected_state(image, high_number=high)
    Path('build/guest-file-exec-program.bin').write_bytes(image)
    Path('build/guest-file-exec-initial-state.bin').write_bytes(raw.initial.encode(raw.initial.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(expected)
    return dict(profile='single', case=case, fault=fault, mutant=control, high_number=high,
                payloads={'parent': image}, tables={'parent': table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row['case'] for row in history],
                history=history, normal_history=normal, expected_state=expected,
                writer_mode_at=mode_at, fault_phase=fault_phase, refusal_generation=0)


def changed_body(source, function, old, new):
    body = bodies(source.decode())[function]
    assert body.count(old) == 1 and source.count(body.encode()) == 1
    return source.replace(body.encode(), body.replace(old, new).encode())


def control_sources(name):
    if name == 'route-swap':
        source = (ROOT/ROUTER).read_bytes()
        a, b = b'{"function":"vfs_exec_io_syscalls"}', b'{"function":"vfs_exec_pio_syscalls"}'
        assert source.count(a) == source.count(b) == 1
        return dict(router_source=source.replace(a, b'__LINKED_SWAP__').replace(b, a).replace(b'__LINKED_SWAP__', b))
    if name in ('seq-keep-fd-high-bits', 'pio-keep-fd-high-bits'):
        seq = name.startswith('seq-')
        source = (ROOT/(SEQUENTIAL if seq else POSITIONAL)).read_bytes()
        changed = changed_body(source, 'vfs_exec_io_syscalls' if seq else 'vfs_exec_pio_syscalls',
            'route_fd:u64 = bit.and(route_raw,route_mask)', 'route_fd:u64 = bit.or(route_raw,route_raw)')
        return {'sequential_source' if seq else 'positional_source': changed}
    if name.startswith('skip-seq-'):
        key = 'skip-pin-validation' if name == 'skip-seq-pin' else 'skip-active-writer'
        return dict(sequential_source=sequential_mutations((ROOT/SEQUENTIAL).read_bytes())[key][0])
    names = {'skip-pio-pin': 'skip-pin-check', 'skip-pio-writer': 'skip-active-writer-check',
             'store-shared-ofd-cursor': 'store-ofd-cursor'}
    changed = positional_mutations((ROOT/POSITIONAL).read_bytes())[names.get(name, name)][0]
    if name == 'store-shared-ofd-cursor':
        old = b'bad_at:u64 = const() {"value":400}'
        assert changed.count(old) == 1
        changed = changed.replace(old, b'bad_at:u64 = const() {"value":448}')
    return dict(positional_source=changed)


def bind_bundle(image, receipt):
    """Bind admitted object bytes and every text byte, resolving only declared calls."""
    final = parse_elf(Path(image).read_bytes())
    text = final['sections']['.text']
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    raw_objects = [Path(path).read_bytes() for path in receipt['object_paths']]
    bundle_path = Path(receipt['object_paths'][0]).parent/'bundle.bin'
    bundle = bundle_path.read_bytes()
    assert receipt['status'] == 'PASS' and receipt['prelink']['code'] == 0
    assert sha(bundle) == receipt['prelink']['input_sha256']
    assert bundle == linked.bundle(raw_objects)
    assert bundle[:8] == b'HIALVS01' and struct.unpack_from('<Q', bundle, 8)[0] == 3
    cursor = 16+3*16
    for index, data in enumerate(raw_objects):
        offset, size = struct.unpack_from('<QQ', bundle, 16+index*16)
        assert (offset, size) == (cursor, len(data)) and bundle[offset:offset+size] == data
        cursor += size
    assert cursor == len(bundle)
    bindings = []
    for key, path, data in zip(('router', 'sequential', 'positional'), receipt['object_paths'], raw_objects):
        meta = receipt['objects'][key]
        assert Path(meta['path']).resolve() == Path(path).resolve()
        assert sha(data) == meta['object_sha256']
        original = parse_elf(data)
        source_text = original['sections']['.text']['data']
        exported = meta['exported']
        entry = original['symbols'][exported]
        assert entry['section'] == original['sections']['.text']['index'] and entry['info'] == 18
        base = final['symbols'][exported]['value']-entry['value']
        expected, relocations = bytearray(source_text), []
        if '.rela.text' in original['sections']:
            rela = original['sections']['.rela.text']['data']
            assert len(rela) % 24 == 0
            for at in range(0, len(rela), 24):
                offset, info, addend = struct.unpack_from('<QQq', rela, at)
                assert info & 0xffffffff == 4 and addend == -4
                assert 0 < offset <= len(expected)-4
                assert expected[offset-1] == 0xe8 and expected[offset:offset+4] == b'\0'*4
                target_name = original['records'][info >> 32]['name']
                target = final['symbols'][target_name]['value']
                displacement = target+addend-(base+offset)
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', expected, offset, displacement)
                relocations.append(dict(offset=offset, symbol=target_name, target=target,
                                        displacement=displacement, addend=addend))
        index = base-text['address']
        assert 0 <= index <= len(text['data'])-len(expected)
        assert text['data'][index:index+len(expected)] == bytes(expected)
        bindings.append(dict(object=path, object_sha256=sha(data), exported=exported,
            original_text_sha256=sha(source_text), linked_text_sha256=sha(bytes(expected)),
            text_base=base, text_bytes=len(expected), relocations=relocations,
            complete_text_matches=True))
    assert sum(len(row['relocations']) for row in bindings) == 2
    return dict(bundle_path=str(bundle_path), bundle_sha256=sha(bundle),
                prelink_input_sha256=receipt['prelink']['input_sha256'],
                exact_bundle_object_bytes=True, bindings=bindings, relocations=2)


def link(out, prepared, base, config, production, control):
    case = prepared['case']
    flags = ['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
        'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE', 'HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS',
        'HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS', raw.FLAG, *config['flags']]
    if prepared['fault']:
        flags.append('HEPTAKERNEL_LINKED_IO_'+prepared['fault'].replace('-', '_').upper())
        if prepared['fault'] in scenario.FAULTS:
            flags.extend(('LINKED_IO_FAULT_PHASE='+str(prepared['fault_phase']),
                          'LINKED_IO_ACTIVE_OFD_MODE_AT='+str(prepared['writer_mode_at'])))
    definitions = ['-D'+flag if '=' in flag else '-D'+flag+'=1' for flag in flags]
    boot, observer = out/(case+'-boot.o'), out/(case+'-observer.o')
    elf, image = out/(case+'.elf'), out/(case+'-multiboot.elf')
    run('cc', *definitions, '-c', '-m64', '-nostdlib', '-fno-pie', '-o', boot, 'arch/x86_64/boot.S')
    privileged = raw.raw_capture.boot_checks(boot)
    disassembly = subprocess.check_output(['objdump', '-dr', boot], text=True)
    (out/(case+'-boot.disassembly')).write_text(disassembly)
    retired = ('gopen_entry', 'gopen_ram_f0', 'gopen_pram_f0', 'gopen_admit_f0',
               'gopen_pio_admit_f0', 'gopen_dup_f0', 'gopen_close_f0', 'gopen_flags_f0',
               'native_restore_user_frame')
    assert all(name not in disassembly for name in retired)
    assert disassembly.count('native_vfs_linked_io_dispatch') == 1
    assert disassembly.count('native_vfs_exec_return_frame') == 1
    dispatch = disassembly.split('<gopen_dispatch>:', 1)[1].split('<gopen_dispatch_return>:', 1)[0]
    for opcode in ('$0x1,%rax', '$0x11,%rax', '$0x12,%rax'):
        assert opcode not in dispatch
    # Each baseline native object is self-contained. Keep exactly the ones the
    # assembled transport still references; all retired I/O objects disappear.
    undefined = {line.split()[-1] for line in subprocess.check_output(['nm', '-u', boot], text=True).splitlines()}
    objects = {name: dict(meta) for name, meta in base.items() if meta['symbol'] in undefined}
    for meta in objects.values():
        meta['object'] = str(Path(meta['object']).resolve())
        assert sha(Path(meta['object']).read_bytes()) == meta['object_sha256']
    assert objects
    run('cc', *(['-DHEPTAKERNEL_LINKED_IO_CONTROL=1'] if control else []),
        '-c', '-m64', '-nostdlib', '-fno-pie', '-o', observer, OBSERVER)
    bundles = [production] + ([control] if control else [])
    object_paths = [path for bundle in bundles for path in bundle['object_paths']]
    for bundle in bundles:
        for key, path in zip(('router', 'sequential', 'positional'), bundle['object_paths']):
            assert sha(Path(path).read_bytes()) == bundle['objects'][key]['object_sha256']
    run('ld', '-nostdlib', '--no-undefined', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '--wrap=native_vfs_linked_io_dispatch', '-T', 'arch/x86_64/linker.ld', '-o', elf,
        boot, observer, *[meta['object'] for meta in objects.values()], *object_paths)
    assert not subprocess.check_output(['nm', '-u', elf]).strip()
    run('objcopy', '-O', 'elf32-i386', elf, image)
    bound = raw.single_build.verify_linked(elf, image, objects, prepared['payloads']['parent'],
                                          prepared['sites'], prepared['old_calls'])
    linked_bindings = [bind_bundle(elf, bundle) for bundle in bundles]
    table = symbols(elf)
    spans = sorted((table[name], table[name]+size, name) for name, size in (
        ('gopen_saved', 128), ('gopen_state', 9024), ('linked_io_observation_count', 8),
        ('linked_io_observation', 26560), ('gopen_capture_descriptor', 16),
        ('gopen_capture_frame', 8), ('gopen_capture_context', 56), ('gopen_exec_selected_frame', 160),
        ('gopen_lifecycle_record', 112), ('gopen_scalar_record', 112),
        ('gexec_tx', 13456), ('gexec_reply', 9024), ('gexec_tables_a', 12288),
        ('gexec_tables_b', 12288), ('stack_bottom', 262144)))
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    fixtures = {}
    for name in ('constants.inc.S', 'user-calls.inc.S', 'return-sites.inc.S',
                 'initial-state.bin', 'expected-state.bin', 'program.bin'):
        data = Path('build/guest-file-exec-'+name).read_bytes()
        path = out/(case+'-'+name)
        path.write_bytes(data)
        fixtures[str(path)] = sha(data)
    return dict(profile='single', case=case, elf=str(elf), image=str(image),
        elf_sha256=sha(elf.read_bytes()), image_sha256=sha(image.read_bytes()),
        objects=objects, binding=bound, linked_bundles=bundles, linked_binding=linked_bindings,
        owned_spans=spans, assembly_privilege_sites=privileged, fixtures=fixtures,
        observer_object=str(observer), observer_object_sha256=sha(observer.read_bytes()),
        old_program_syscalls=prepared['old_calls'], calls=prepared['calls'], tables=prepared['tables'],
        refusal_generation=0, full_register_user_checks=True, actual_state_bytes=9024,
        actual_user_window=[0x600000, 4096], retired_assembly_references=list(retired),
        omitted_unreferenced_baseline_objects=sorted(set(base)-set(objects)),
        unresolved_boot_symbols=sorted(undefined),
        selected_baseline_symbols=sorted(meta['symbol'] for meta in objects.values()),
        omitted_baseline_symbols=sorted(meta['symbol'] for name, meta in base.items() if name not in objects),
        assembly_io_number_selection_removed=True, one_common_hia_router=True,
        non_io_assembly_dispatch_retained=True, control_selected_only_after_exec=bool(control),
        raw_terminal_unchanged=True)


def observe(args, out, record, prepared, board):
    case, table = prepared['case'], symbols(record['elf'])
    stem = case+'-'+board
    trace, frames, states = (out/(stem+suffix) for suffix in ('.trace', '.frames', '.states'))
    command = [args.qemu, '-accel', 'tcg', '-machine', board, '-cpu', 'max', '-m', '128M',
        '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', record['image'],
        '-d', 'int', '-D', str(trace),
        '-chardev', 'file,id=capture,path='+str(frames), '-device', 'isa-debugcon,iobase=0xe9,chardev=capture',
        '-chardev', 'file,id=states,path='+str(states), '-device', 'isa-debugcon,iobase=0xe8,chardev=states']
    process = subprocess.run(command, capture_output=True, timeout=30)
    (out/(stem+'.log')).write_bytes(process.stdout)
    (out/(stem+'.stderr')).write_bytes(process.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2)+'\n')
    assert not process.stderr
    parser = sequential_guest.capture_records if prepared['fault'] == 'bad-canary' else prior.capture_records
    captured = parser(frames.read_bytes(), record, prepared)
    observed = prior.io_records(states.read_bytes())
    indices = [i for i, row in enumerate(prepared['rows'][:captured['raw_captures']])
               if row[1] in scenario.NUMBERS+scenario.UNSUPPORTED and 'saved' in captured['calls'][i]]
    assert len(indices) == len(observed)
    joined, disagreements, handoffs = [], [], []
    for index, item in zip(indices, observed):
        kind, nr, fd, address, count, offset, wanted, payload = prepared['rows'][index]
        assert item['input_before'] == item['input_after'] == bytes.fromhex(captured['calls'][index]['saved'])
        assert (item['qptr'], item['uptr'], item['sptr']) == (table['gopen_saved'], 0x600000, table['gopen_state'])
        assert item['result'] == wanted and item['raw_u32'] == wanted & 0xffffffff, (case, index, item['result'], wanted)
        assert struct.unpack_from('<Q', item['input_before'], 0)[0] == nr & scenario.U64
        assert struct.unpack_from('<Q', item['input_before'], 24)[0] == fd & scenario.U64
        assert struct.unpack_from('<Q', item['input_before'], 64)[0] == offset & scenario.U64
        entry = prepared['history'][index]
        before, after = entry['before'], entry['after']
        user = bytearray(item['user_before'])
        if index == scenario.FIRST_PIO:
            initial_user = bytearray(4096)
            initial_user[0xf00:0xf06] = b'alpha\0'
            initial_user[0xf10:0xf15] = b'beta\0'
            assert user == initial_user, (case, index, 'complete initial post-exec I/O page')
        if nr in (0, 17) and wanted > 0:
            user[address-scenario.BASE:address-scenario.BASE+wanted] = entry['read_bytes']
        if nr in (1, 18) and wanted > 0:
            assert user[address-scenario.BASE:address-scenario.BASE+count] == payload
        assert (item['state_before'], item['state_after'], item['user_after']) == (
            before, after, bytes(user)), (case, index, 'complete state/user effects')
        assert after[8992:] == before[8992:]
        prefix_unchanged = before[:768] == after[:768]
        if nr in (17, 18) and case != 'store-shared-ofd-cursor':
            assert prefix_unchanged
        if nr == 17:
            assert after == before
        if wanted <= 0:
            assert after == before and item['user_after'] == item['user_before']
        normal = prepared['normal_history'][index]
        normal_value = normal['case'][6]
        normal_user = bytearray(item['user_before'])
        if nr in (0, 17) and normal_value > 0:
            normal_user[address-scenario.BASE:address-scenario.BASE+normal_value] = normal['read_bytes']
        equal = (before == normal['before'] and after == normal['after'] and wanted == normal_value
                 and bytes(user) == bytes(normal_user))
        if prepared['mutant'] and not equal:
            disagreements.append(index)
        joined.append(dict(phase=index, nr=nr, result=wanted, raw_fd=fd & scenario.U64,
            raw_r10=offset & scenario.U64, native_u32=item['raw_u32'], native_record=item['counter'],
            state_before_sha256=sha(before), state_after_sha256=sha(after),
            user_before_sha256=sha(item['user_before']), user_after_sha256=sha(bytes(user)),
            pin_before=list(struct.unpack_from('<4Q', before, 8992)),
            pin_after=list(struct.unpack_from('<4Q', after, 8992)),
            changed_state_offsets=[at for at, (a, b) in enumerate(zip(before, after)) if a != b],
            fd_ofd_prefix_unchanged=prefix_unchanged, complete_state_and_user_match=True,
            unchanged_production_model_equal=equal, after_actual_exec=index >= record['old_program_syscalls']))
    for j in range(len(indices)-1):
        a, b = indices[j:j+2]
        if b == a+1:
            assert observed[j]['state_after'] == observed[j+1]['state_before']
            nr_a, nr_b = prepared['rows'][a][1], prepared['rows'][b][1]
            if (nr_a in (0, 1) and nr_b in (17, 18)) or (nr_a in (17, 18) and nr_b in (0, 1)):
                assert observed[j]['user_after'] == observed[j+1]['user_before']
                handoffs.append(dict(from_phase=a, to_phase=b, from_nr=nr_a, to_nr=nr_b,
                                     complete_state_and_user_identical=True))
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    admitted = captured['raw_captures']-int(prepared['fault'] == 'bad-canary')
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == admitted
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == 5
    if not prepared['fault'] and not prepared['mutant']:
        assert process.returncode == 45 and not events and lines.count(raw.old_single.SUCCESS) == 1
        assert {prepared['rows'][i][1] for i in indices if i >= record['old_program_syscalls']} >= set(scenario.NUMBERS)
        assert sum(prepared['rows'][i][1] in scenario.UNSUPPORTED for i in indices) == 1
        assert len(handoffs) >= 2 and not disagreements
        status = 'PASS'
    elif prepared['fault'] == 'bad-canary':
        assert process.returncode == 35 and not events
        assert lines.count(b'HIA GUEST OPEN STATE MISMATCH') == 1
        assert captured['calls'][-1]['stack_canary_refused']
        assert len(indices) == 3 and all(i < record['old_program_syscalls'] for i in indices)
        status = 'REFUSED'
    else:
        assert process.returncode == 35 and len(events) == 1
        event = events[0]
        rip = prepared['tables']['parent']['exec_bad' if prepared['mutant'] else 'exec_refusal_done']
        assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'], event['rsp']) == (6, 0, 3, 0x43, rip, 0x602000)
        marker = b'HIA GUEST OPEN USER MISMATCH' if prepared['mutant'] else b'HIA GUEST OPEN STATE MISMATCH'
        assert lines.count(marker) == 1
        status = 'DETECTED' if prepared['mutant'] else 'REFUSED'
        if prepared['mutant']:
            terminal, first = scenario.CONTROL_END.get(case, (prepared['fault_phase'], prepared['fault_phase']))
            assert captured['raw_captures'] == terminal+1
            assert disagreements and disagreements[0] == first, (case, disagreements)
    msrs = raw.raw_capture.msr_snapshot(
        {'expected_lstar': table['native_vfs_syscall_dispatch']+raw.raw_capture.HIGH}, process.stdout.decode())
    for meta in record['objects'].values():
        assert sha(Path(meta['object']).read_bytes()) == meta['object_sha256']
    raw.single_build.verify_linked(Path(record['elf']), Path(record['image']), record['objects'],
        prepared['payloads']['parent'], prepared['sites'], prepared['old_calls'])
    assert [bind_bundle(record['elf'], bundle) for bundle in record['linked_bundles']] == record['linked_binding']
    assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
    assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
        raw_captures=captured['raw_captures'], selected_returns=captured['selected_returns'],
        native_router_calls=len(observed),
        native_io_calls=sum(prepared['rows'][i][1] in scenario.NUMBERS for i in indices),
        read_calls=sum(prepared['rows'][i][1] == 0 for i in indices),
        write_calls=sum(prepared['rows'][i][1] == 1 for i in indices),
        pread_calls=sum(prepared['rows'][i][1] == 17 for i in indices),
        pwrite_calls=sum(prepared['rows'][i][1] == 18 for i in indices),
        unsupported_calls=sum(prepared['rows'][i][1] in scenario.UNSUPPORTED for i in indices),
        native_router_after_exec=sum(i >= record['old_program_syscalls'] for i in indices),
        native_io_after_exec=sum(i >= record['old_program_syscalls'] and prepared['rows'][i][1] in scenario.NUMBERS for i in indices),
        raw_evidence=captured, joined=joined, cross_provider_handoffs=handoffs, events=events, msrs=msrs,
        trace_sha256=sha(trace.read_bytes()), frames_sha256=sha(frames.read_bytes()),
        states_sha256=sha(states.read_bytes()), log_sha256=sha(process.stdout),
        pin32_never_written_by_native_io=True, fault_injection=prepared['fault'],
        compiler_control=prepared['mutant'], first_production_model_disagreement=disagreements[0] if disagreements else None,
        strict_full_width_number_profile=prepared['high_number'],
        linux_equivalence_claim=case == 'ok')


def linux_number_probe():
    syscall = raw.setter_exec.raw_syscall()
    rows = []
    for nr, wanted in ((17, -9), ((1 << 32)|17, -9), (4095, -38), ((1 << 32)|4095, -38)):
        value = syscall(nr, -1, 0, 0, 0)
        assert value == wanted
        rows.append(dict(raw_nr=nr, raw_fd=-1, address=0, count=0, offset=0, result=value))
    return dict(status='OBSERVED', machine=os.uname().machine, linux_release=os.uname().release,
        calls=rows, linux_uses_low_32_number_bits=True, strict_hia_profile_differs=True,
        full_linux_acceptance='HOLD')


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    cases = args.case or list(CASES)
    report = dict(schema='heptakernel.native-vfs-linked-io-guest.v1', status='FAIL', inputs=inputs,
        builds=[], observations=[], selected_cases=cases, complete_campaign=cases == list(CASES),
        full_linux_acceptance='HOLD', all_target_code_hia=False, general_faultable_user_copy=False,
        strict_full_width_number_profile_is_not_linux_number_normalization=True,
        active_writer_gate_is_explicit_new_profile_invariant=True)

    def save():
        (out/'report.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')

    save()
    try:
        identity = dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
            capture=raw.raw_capture.validate_capture(args.capture_compiler_dir),
            views=validate_views(args.views_compiler_dir))
        execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identity, execution_tools=execution)
        report['original_raw_guard_refusal'] = raw.guard_refusal(out)
        derivations = derive(out)
        report['fixture_derivations'] = derivations
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config = raw.compile_base(args)
        report['native_entry'] = config
        production = linked.build_bundle(args.views_compiler_dir/'compiler-rebuilt-2',
                                         args.compiler, out/'production-bundle')
        report['production_bundle'] = production
        report['linux_number_probe'] = linux_number_probe()
        controls = {}
        for case in cases:
            prepared = prepare(case)
            control = None
            name = prepared['mutant']
            if name:
                if name not in controls:
                    controls[name] = linked.build_bundle(args.views_compiler_dir/'compiler-rebuilt-2',
                        args.compiler, out/('control-'+name), symbol_suffix='_control', **control_sources(name))
                    # A target-swap changes relocation targets even when unresolved
                    # call operands and the whole unlinked .text stay identical.
                    assert any(controls[name]['objects'][key]['object_sha256'] != production['objects'][key]['object_sha256']
                               for key in ('router', 'sequential', 'positional'))
                control = controls[name]
            record = link(out, prepared, base, config, production, control)
            report['builds'].append(record)
            save()
            if case == 'ok':
                original_scenario = prior.scenario
                try:
                    prior.scenario = scenario
                    report['linux_reference'] = prior.linux_reference(prepared['payloads']['parent'], out/'linux-reference.json')
                finally:
                    prior.scenario = original_scenario
            for board in ('pc', 'q35'):
                observation = observe(args, out, record, prepared, board)
                report['observations'].append(observation)
                save()
                print(case+'/'+board+': actual exec and linked native full9024 I/O '+observation['status'], flush=True)
        altered = {row['path']: row['after_sha256'] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT/name).read_bytes()) == altered.get(name, digest), name
        assert identity == dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
            capture=raw.raw_capture.validate_capture(args.capture_compiler_dir),
            views=validate_views(args.views_compiler_dir))
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positive = [row for row in report['observations'] if row['case'] == 'ok']
        report.update(status='PASS', all_inputs_reread=True, guest_runs=len(report['observations']),
            positive_raw_captures=sum(row['raw_captures'] for row in positive),
            positive_native_router_calls=sum(row['native_router_calls'] for row in positive),
            positive_native_io_calls=sum(row['native_io_calls'] for row in positive),
            positive_read_calls=sum(row['read_calls'] for row in positive),
            positive_write_calls=sum(row['write_calls'] for row in positive),
            positive_pread_calls=sum(row['pread_calls'] for row in positive),
            positive_pwrite_calls=sum(row['pwrite_calls'] for row in positive),
            actual_exec_publications=len(report['observations']))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'views-compiler-dir', 'kernel-compiler-dir', 'capture-compiler-dir'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workspace-worker', action='store_true')
    parser.add_argument('--case', action='append', choices=tuple(CASES))
    args = parser.parse_args()
    for name in ('compiler', 'views_compiler_dir', 'kernel_compiler_dir', 'capture_compiler_dir'):
        setattr(args, name, getattr(args, name).resolve())
    if args.qemu_binary:
        args.qemu_binary = args.qemu_binary.resolve()
    if args.workspace_worker:
        report = worker(args)
    else:
        out = args.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
        workspace = out/'workspace'
        workspace.mkdir()
        inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT/name, workspace/name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items():
            target = workspace/name
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT/name, target)
            assert sha(target.read_bytes()) == digest, name
        command = [sys.executable, '-I', '-S', '-B',
            str(workspace/'tests/test_guest_native_vfs_linked_io_syscalls.py'), '--workspace-worker',
            '--compiler', str(args.compiler), '--views-compiler-dir', str(args.views_compiler_dir),
            '--kernel-compiler-dir', str(args.kernel_compiler_dir),
            '--capture-compiler-dir', str(args.capture_compiler_dir), '--qemu', args.qemu,
            '--output', str(out/'run')]
        if args.qemu_binary:
            command += ['--qemu-binary', str(args.qemu_binary)]
        for case in args.case or ():
            command += ['--case', case]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out/'run/report.json').read_bytes())
        assert report['inputs'] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT/name).read_bytes()) == digest, ('live input changed', name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out/'report.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    print(json.dumps({key: report[key] for key in ('status', 'guest_runs', 'positive_raw_captures',
        'positive_native_io_calls', 'positive_read_calls', 'positive_write_calls',
        'positive_pread_calls', 'positive_pwrite_calls')}), flush=True)


if __name__ == '__main__':
    main()
