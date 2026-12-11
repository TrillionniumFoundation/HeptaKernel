#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the native HIA VFS admission/copy/commit coordinator on PC and Q35."""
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
import build_hia_vfs_usercopy_coordinator as builder
import kernel_views_contract as contract
import test_x86_usercopy_vfs as base
import test_x86_usercopy as copier
import usercopy_vfs_support as support
from hia_object_snapshot import sealed_objects, verify_originals
from hia_view_prelink24 import load_gate
from test_guest_native_syscall_setup import bind, run, sha, text_section
from test_x86_pf_user import events

FIXTURE = ROOT / 'tests/fixtures/x86_vfs_usercopy_coordinator.S'
LINKER = ROOT / 'tests/fixtures/x86_usercopy.ld'


def build(directory, fixture_inputs, case, graph, gate, gate_receipt):
    directory.mkdir(parents=True, exist_ok=False)
    observer, elf, image = (directory / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
    defines = dict(UV_DIRECTION=case['direction'], UV_FIRST_PTE=base.RIGHTS[case['pages'][0]],
                   UV_SECOND_PTE=base.RIGHTS[case['pages'][1]])
    command = ['cc', '-m64', '-c', '-nostdlib', '-fno-pie',
               *(f'-D{key}={value}' for key, value in defines.items()),
               '-Wa,-I,' + str(fixture_inputs), str(FIXTURE), '-o', str(observer)]
    run(*command)
    disassembly = run('objdump', '-dr', observer).decode()
    (directory / 'observer.disassembly').write_text(disassembly)
    assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?)\s*$', disassembly, re.M)
    coordinator_entry = 'native_vfs_' + case['operation'] + '_usercopy'
    undefined = {line.split()[-1] for line in run('nm', '-u', observer).decode().splitlines()}
    assert undefined == {'native_usercopy', coordinator_entry}
    assert len(re.findall(r'\bR_X86_64_PLT32\s+native_usercopy-', disassembly)) == 1
    with sealed_objects([observer], [sha(observer.read_bytes())]) as boot, \
            sealed_objects(graph['object_paths'], graph['object_sha256']) as snapshot:
        admission = builder.admit_snapshot(directory, snapshot, graph['vfs'], graph['coordinator'],
                                            graph['usercopy'], gate, gate_receipt)
        link = ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', str(LINKER),
                '-o', str(elf), *map(str, boot['paths']), *map(str, snapshot['paths'])]
        process = subprocess.run(link, capture_output=True, timeout=60,
                                 pass_fds=boot['descriptors'] + snapshot['descriptors'])
        (directory / 'link.stdout').write_bytes(process.stdout)
        (directory / 'link.stderr').write_bytes(process.stderr)
        assert process.returncode == 0, process.stderr
        ordinary_binding = base.bundle_binding(elf, graph['vfs'], snapshot['payloads'][:6])
        coordinator_binding = contract.linked_binding(snapshot['payloads'][6], elf)
        verify_originals(graph['object_paths'], snapshot['payloads'])
        verify_originals([observer], boot['payloads'])
    assert not run('nm', '-u', elf).strip()
    run('objcopy', '-O', 'elf32-i386', elf, image)
    symbols = bind(elf, image, {'usercopy': graph['usercopy']})
    extents = {name: (symbols[name], size) for name, size in (
        ('pml4', 4096), ('pdpt', 4096), ('kernel_pd', 4096), ('user_pt', 4096),
        ('idt', 4096), ('tss', 104), ('boot_stack', 262144), ('fault_stack', 16384),
        ('user_first', 8192), ('metadata', 256), ('request', 136), ('stage', 4096), ('state', 9024))}
    for name, (start, size) in extents.items():
        assert 0x100000 <= start < start + size <= 0x400000, name
    for name in ('pml4', 'pdpt', 'kernel_pd', 'user_pt', 'user_first', 'user_second'):
        assert symbols[name] % 4096 == 0
    ordered = sorted((start, start + size, name) for name, (start, size) in extents.items())
    assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))
    text_start, native = text_section(elf)
    assert all(end <= text_start or text_start + len(native) <= start for start, end, _ in ordered)
    assert symbols['user_second'] - symbols['user_first'] == 4096
    for label, size in (('boot', 262144), ('fault', 16384)):
        assert symbols[label + '_top'] - symbols[label + '_stack'] == size and symbols[label + '_top'] % 16 == 0
    for name, size in (('request', 136), ('stage', 4096), ('state', 9024)):
        assert symbols[name + '_guard'] + 8 == symbols[name]
        assert symbols[name + '_end_guard'] == symbols[name] + size
    inputs = {key: dict(path=str(fixture_inputs / (key + '.bin')), bytes=len(case[key]), sha256=sha(case[key]))
              for key in support.ROOT_KEYS}
    initial = base.initial_root_binding(elf, image, symbols, inputs)
    binding = dict(elf=str(elf), image=str(image), elf_sha256=sha(elf.read_bytes()), image_sha256=sha(image.read_bytes()),
                   observer_sha256=sha(observer.read_bytes()), symbols=symbols, extents=extents,
                   graph=graph, admission=admission, ordinary_binding=ordinary_binding,
                   coordinator_binding=coordinator_binding, fixture_inputs=inputs, initial_root_binding=initial,
                   coordinator_entry=coordinator_entry, compile_command=command, defines=defines,
                   assembly_boot_and_final_observation_only=True, assembly_rawcopy_calls_are_query_only=True,
                   assembly_vfs_admission_prefix_publication_commit=False,
                   native_text_disjoint_from_resident_data=True, physical_user_roots_disjoint=True)
    (directory / 'build.json').write_text(json.dumps(binding, indent=2, sort_keys=True) + '\n')
    return binding


def verify_linked(binding):
    elf, image, graph = Path(binding['elf']), Path(binding['image']), binding['graph']
    assert sha(elf.read_bytes()) == binding['elf_sha256'] and sha(image.read_bytes()) == binding['image_sha256']
    assert bind(elf, image, {'usercopy': graph['usercopy']}) == binding['symbols']
    assert base.bundle_binding(elf, graph['vfs']) == binding['ordinary_binding']
    assert contract.linked_binding(Path(graph['coordinator']['path']).read_bytes(), elf) == binding['coordinator_binding']
    assert base.initial_root_binding(elf, image, binding['symbols'], binding['fixture_inputs']) == binding['initial_root_binding']


def decode(raw):
    assert raw[:5] == b'UCC01', raw[:80]
    # Same fixed observation sizes, with distinct coordinator counter semantics.
    return base.decode(b'UCV01' + raw[5:])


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
    assert process['exit'] == 33
    verify_linked(binding)
    raw = frames.read_bytes()
    return dict(process=process, data=decode(raw), events=events(trace.read_text()),
                frames_sha256=sha(raw), trace_sha256=sha(trace.read_bytes()))


def verify(actual, case, binding, shape):
    data, hardware, symbols = actual['data'], actual['events'], binding['symbols']
    meta = struct.unpack('<32Q', data['metadata'])
    assert data['guards'] == struct.pack('<12Q', *([base.GUARD] * 12)), 'resident guard changed'
    for key in support.ROOT_KEYS:
        assert data[key] == case['expected_' + key], ('complete root differs', case['name'], key)
    assert meta[0] == 1, 'native coordinator entry count'
    assert not any(meta[index] for index in (1, 3, 4, 5)), 'assembly populated native intermediate observations'
    assert meta[6] == case['final_u64'], 'full-width native coordinator result'
    assert (meta[7], meta[8]) == (symbols['gs_marker'], symbols['kgs_marker'])
    assert meta[9] & 0x80010000 == 0x80010000 and meta[10] == symbols['pml4']
    assert not meta[11] & 0x211000
    assert meta[14] == meta[15] == symbols['boot_top'], 'native coordinator stack not restored'
    assert meta[16:22] == base.CANARIES, 'callee-saved register changed'
    assert meta[22] & 0x600 == 0
    assert meta[23] == symbols['native_usercopy'] + shape['pf']
    assert meta[24:26] == (0x18, 0x10) and not any(meta[26:])
    for index, rights in enumerate(case['pages']):
        observed = meta[12 + index]
        if rights == 'none':
            assert observed == 0
        else:
            wanted = (1 << 63) | symbols['user_first' if index == 0 else 'user_second'] | base.RIGHTS[rights]
            assert observed & ~0x60 == wanted, ('PTE changed', index)
    assert all(not row['software'] for row in hardware)
    assert len(hardware) == case['page_faults'], ('unexpected exception count', hardware)
    if case['fault'] is None:
        assert meta[2] == 0
    else:
        fault, row = case['fault'], hardware[0]
        site = 'to_store' if case['direction'] else 'from_load'
        assert (row['vector'], row['cpl'], row['cs'], row['error'], row['rip'], row['cr2']) == (
            14, 0, 0x18, fault['error'], symbols['native_usercopy'] + shape[site], fault['address'])
        assert meta[2] == fault['address']
        registers = row['registers']
        assert (registers['rdi'], registers['rsi'], registers['rdx'], registers['rcx'], registers['r8']) == (
            fault['address'], symbols['stage'] + fault['prefix'], case['copy_count'], case['direction'], fault['prefix'])
        assert symbols['boot_stack'] + 168 <= registers['rsp'] < symbols['boot_top']
        assert registers['rsp'] % 16 == 8, 'native CALL stack alignment'
        assert row['cr3'] == symbols['pml4'] and row['rflags'] & 0x600 == 0
    return dict(complete_request_stage_state_user_equal=True, full_width_result_equal=True,
                native_coordinator_calls=meta[0], recovered_page_faults=len(hardware),
                full_native_stack_unwound=True, gs_callee_saved_guards_and_permissions_preserved=True,
                actual_fault_registers_bind_native_prefix=True,
                prefix_word=struct.unpack_from('<Q', data['request'], 128)[0],
                assembly_intermediate_results_or_prefix_publication=False,
                scope='exclusive resident VFS roots and fixed-window production native copy')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'usercopy-compiler-dir', 'views-compiler-dir', 'subviews-compiler-dir',
                 'core-compiler', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--board', action='append', choices=base.BOARDS, default=[])
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-usercopy-coordinator-guest.v1', status='FAIL',
                  full_linux_acceptance='HOLD', general_process_user_memory_qualified=False,
                  real_syscall_entry_exit_qualified=False, general_native_privileged_linker_qualified=False,
                  assembly_admission_copy_commit_coordinator=False,
                  development_filtered=bool(args.case or args.board), cases=[],
                  required_preconditions=['CPL0 SysV call with DF0 and IF0 on one BSP',
                      'four-level paging with CR0.WP set and CR4.SMAP clear',
                      'resident pairwise-disjoint request/stage/state with exclusive stable VFS state',
                      'fixed user window owned by caller with no physical alias to kernel resources',
                      'resident mapped call/exception stack with no live red-zone data',
                      'unchanged native PF handler installed using the same virtual code alias'])
    retained = {}

    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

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
        boards = tuple(args.board) if args.board else base.BOARDS
        paths = builder.input_paths() | {Path(__file__).resolve(), FIXTURE, LINKER}
        frozen = base.identities(paths)
        qemu = Path(shutil.which(str(args.qemu)) or args.qemu).resolve()
        binary = Path(shutil.which(str(args.qemu_binary)) or args.qemu_binary).resolve()
        tools = {name: base.tool_identity(path) for name, path in (
            ('python', Path(sys.executable)), ('qemu_launcher', qemu), ('qemu_binary', binary),
            ('coordinator_compiler', args.compiler_dir / 'compiler-rebuilt-2'),
            ('usercopy_compiler', args.usercopy_compiler_dir / 'compiler-rebuilt-2'),
            ('views_compiler', args.views_compiler_dir / 'compiler-rebuilt-2'),
            ('subviews_compiler', args.subviews_compiler_dir / 'compiler-rebuilt-2'), ('core_compiler', args.core_compiler),
            *((name, Path(shutil.which(name))) for name in ('cc', 'as', 'ld', 'objcopy', 'objdump', 'nm')))}
        report.update(source_inputs=frozen, tools=tools, qemu_version=run(qemu, '--version').decode().strip(),
                      selected_cases=[case['name'] for case in selected], boards=boards,
                      expected_fixtures=support.manifest(selected))
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        remember_tree(output / 'inputs')
        fixtures = output / 'fixtures'
        assert support.write_fixtures(fixtures) == support.manifest()
        remember_tree(fixtures)
        save()
        graph = builder.build_bundle(args.compiler_dir, args.usercopy_compiler_dir, args.views_compiler_dir,
                                     args.subviews_compiler_dir, args.core_compiler, output / 'native-graph')
        report['native_graph'] = graph
        assert all(frozen.get(name) == value for name, value in graph['source_inputs'].items())
        remember_tree(output / 'native-graph')
        shape = copier.native_shape(graph['usercopy'])
        raw_report = json.loads((args.usercopy_compiler_dir / 'report.json').read_bytes())
        shape['pf'] = raw_report['usercopy']['offsets']['pf']
        report['rawcopy_shape'] = shape
        gate_dir = output / 'guest-gate'
        gate_dir.mkdir()
        library, gate, gate_receipt = load_gate(gate_dir, args.core_compiler.resolve())
        remember_tree(gate_dir)
        bindings = []
        for case in selected:
            directory = output / 'guests' / case['name']
            binding = build(directory, fixtures / case['name'], case, graph, gate, gate_receipt)
            bindings.append(binding)
            remember_tree(directory)
            for board in boards:
                actual = observe(qemu, directory, board, binding)
                checked = verify(actual, case, binding, shape)
                row = dict(name=case['name'], operation=case['operation'], board=board, status='PASS', checks=checked,
                           metadata=list(struct.unpack('<32Q', actual['data']['metadata'])), hardware_events=actual['events'],
                           roots={key: dict(bytes=len(value), sha256=sha(value)) for key, value in actual['data'].items()},
                           process=actual['process'], frames_sha256=actual['frames_sha256'], trace_sha256=actual['trace_sha256'],
                           image_sha256=binding['image_sha256'], elf_sha256=binding['elf_sha256'])
                (directory / (board + '.observation.json')).write_text(json.dumps(row, sort_keys=True, indent=2) + '\n')
                remember_tree(directory)
                report['cases'].append(row)
                save()
                print(json.dumps(dict(case=case['name'], board=board, status='PASS',
                                      result=case['final_signed'], page_faults=case['page_faults'])), flush=True)
        counts = dict(cases=len(selected), guest_executions=len(selected) * len(boards),
                      native_coordinator_calls=len(report['cases']),
                      recovered_page_faults=sum(case['page_faults'] for case in selected) * len(boards),
                      complete_root_bytes_per_run=21448, ordinary_objects=6, privileged_objects=2,
                      coordinator_external_call_sites=6)
        assert len(report['cases']) == counts['guest_executions']
        if not report['development_filtered']:
            assert (counts['cases'], counts['guest_executions'], counts['recovered_page_faults']) == (26, 52, 22)
        assert frozen == base.identities(paths)
        assert tools == {name: base.tool_identity(row['path']) for name, row in tools.items()}
        assert graph['qualifications']['coordinator'] == builder.bootstrap.validate_compiler(args.compiler_dir)
        assert graph['qualifications']['usercopy'] == builder.raw_bootstrap.validate_compiler(args.usercopy_compiler_dir)
        for case in rows:
            for key, value in case.items():
                if isinstance(value, bytes):
                    assert (fixtures / case['name'] / (key + '.bin')).read_bytes() == value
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
