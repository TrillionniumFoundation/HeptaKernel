#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute resident native VFS admission/copy/commit on isolated QEMU boards.

Six unchanged ordinary HIA objects pass native admission on immutable inputs;
the same sealed bytes are linked with the separately qualified privileged copier.
Assembly provides explicit boot, call coordination and final observation. This
is not a native syscall coordinator or general process-owned user memory.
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
sys.path[:0] = [str(ROOT), str(ROOT / 'tests'), str(ROOT / 'tools')]
import usercopy_vfs_support as support
import test_x86_usercopy as copier
from tools import bootstrap_hia_usercopy as usercopy_bootstrap
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf as parse_elf, gate_call
from hia_link_views_support import bundle as gate_bundle, abi_records
from hia_view_prelink24 import load_gate as load_guest_gate
from test_guest_native_syscall_setup import bind, compile_object, run, sha, text_section
from test_x86_pf_user import events

FIXTURE = ROOT / 'tests/fixtures/x86_usercopy_vfs.S'
LINKER = ROOT / 'tests/fixtures/x86_usercopy.ld'
SOURCE = ROOT / 'src/x86_native_usercopy.hepta'
RIGHTS = {'none': 0, 'ro': 5, 'rw': 7}
BOARDS = ('pc', 'q35')
CANARIES = (0x1515151515151515, 0x1414141414141414, 0x1313131313131313,
            0x1212121212121212, 0xbebebebebebebebe, 0xbcbcbcbcbcbcbcbc)
GUARD = 0x1111222233334444


def source_inputs():
    paths = {Path(__file__).resolve(), FIXTURE, LINKER, SOURCE,
             *usercopy_bootstrap.input_paths(),
             *ROOT.glob('compatibility/*toolchain-lock.json'),
             ROOT / 'compatibility/hia-view-prelink24-lock.json',
             ROOT / 'compatibility/hia-view-prelink32-lock.json',
             ROOT / 'compatibility/linux-source-lock.json', ROOT / 'tools/vfs_read_stage.mk',
             ROOT / 'src/hia_view_prelink.hepta', ROOT / 'src/hia_view_prelink24.hepta',
             *support.write_build.REFERENCE.iterdir()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file() and not any(
                    part in ('.toolchain', 'build') for part in path.parts):
                paths.add(path)
                paths.update(value.resolve() for value in vars(module).values()
                             if isinstance(value, Path) and value.is_file()
                             and value.resolve().is_relative_to(ROOT)
                             and not any(part in ('.toolchain', 'build') for part in value.parts))
    return paths


def identities(paths):
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def image_layout(raw):
    """Read ELF file-backed sections and load mappings without executing them."""
    assert raw[:4] == b'\x7fELF' and raw[5:7] == b'\x01\x01'
    if raw[4] == 2:
        section_offset = struct.unpack_from('<Q', raw, 40)[0]
        section_stride, section_count, name_index = struct.unpack_from('<HHH', raw, 58)
        program_offset = struct.unpack_from('<Q', raw, 32)[0]
        program_stride, program_count = struct.unpack_from('<HH', raw, 54)
        section_format, program_format = '<IIQQQQIIQQ', '<IIQQQQQQ'
    else:
        assert raw[4] == 1
        section_offset = struct.unpack_from('<I', raw, 32)[0]
        section_stride, section_count, name_index = struct.unpack_from('<HHH', raw, 46)
        program_offset = struct.unpack_from('<I', raw, 28)[0]
        program_stride, program_count = struct.unpack_from('<HH', raw, 42)
        section_format, program_format = '<10I', '<8I'
    assert section_stride == struct.calcsize(section_format)
    assert program_stride == struct.calcsize(program_format)
    sections = [struct.unpack_from(section_format, raw, section_offset + index * section_stride)
                for index in range(section_count)]
    names = sections[name_index]
    strings = raw[names[4]:names[4] + names[5]]
    named = [dict(index=index, name=strings[row[0]:].split(b'\0', 1)[0].decode(),
                  type=row[1], flags=row[2], address=row[3], offset=row[4], bytes=row[5])
             for index, row in enumerate(sections)]
    segments = []
    for index in range(program_count):
        row = struct.unpack_from(program_format, raw, program_offset + index * program_stride)
        if row[0] != 1:
            continue
        flags, offset, address, physical, filesz, memsz = (
            row[1:7] if raw[4] == 2 else (row[6], *row[1:6]))
        assert filesz <= memsz and offset + filesz <= len(raw)
        segments.append(dict(index=index, flags=flags, offset=offset, address=address,
                             physical=physical, file_bytes=filesz, memory_bytes=memsz))
    return dict(bits=64 if raw[4] == 2 else 32, sections=named, segments=segments)


def initial_root_binding(elf, image, symbols, fixture_inputs):
    """Bind each serialized input to the bytes the loader places at its root."""
    result = {}
    for kind, path, bits in (('elf64', elf, 64), ('elf32', image, 32)):
        raw = Path(path).read_bytes()
        layout = image_layout(raw)
        assert layout['bits'] == bits
        roots = {}
        for key in support.ROOT_KEYS:
            source = fixture_inputs[key]
            expected = Path(source['path']).read_bytes()
            assert len(expected) == source['bytes'] and sha(expected) == source['sha256']
            base = symbols['user_first' if key == 'user' else key]
            end = base + len(expected)
            sections = [section for section in layout['sections']
                        if section['type'] == 1 and section['flags'] & 2
                        and section['address'] <= base and end <= section['address'] + section['bytes']]
            assert len(sections) == 1, ('initial root section', kind, key)
            section = sections[0]
            offset = section['offset'] + base - section['address']
            assert raw[offset:offset + len(expected)] == expected, ('serialized root differs', kind, key)
            segments = [segment for segment in layout['segments']
                        if segment['address'] <= base and end <= segment['address'] + segment['file_bytes']]
            assert len(segments) == 1, ('initial root load mapping', kind, key)
            segment = segments[0]
            assert segment['address'] == segment['physical'], 'fixture uses identity physical loading'
            assert segment['flags'] == 6, 'initial roots must be in the RW load segment'
            assert segment['offset'] + base - segment['address'] == offset
            roots[key] = dict(address=base, bytes=len(expected), sha256=sha(expected),
                              file_offset=offset, section=section['name'], section_index=section['index'],
                              segment_index=segment['index'], load_address=base)
        result[kind] = dict(bits=bits, roots=roots, serialized_and_load_bytes_equal=True)
    return result


def bundle_binding(kernel, bundle, payloads=None):
    """Bind every ordinary object byte, allowing exactly its declared calls."""
    final = parse_elf(Path(kernel).read_bytes())
    text = final['sections']['.text']; rows = []
    for index, path in enumerate(bundle['object_paths']):
        raw = Path(path).read_bytes() if payloads is None else payloads[index]
        assert sha(raw) == bundle['object_sha256'][index]
        original = parse_elf(raw)
        exported = [(name, symbol) for name, symbol in original['symbols'].items()
                    if symbol['info'] == 18 and symbol['section'] == 1]
        assert len(exported) == 1
        name, entry = exported[0]
        base = final['symbols'][name]['value'] - entry['value']
        expected = bytearray(original['sections']['.text']['data'])
        section = original['sections']['.rela.text']; relocations = []
        for at in range(0, section['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', section['data'], at)
            target_name = original['records'][info >> 32]['name']
            target = final['symbols'][target_name]['value']
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[offset - 1] == 0xe8 and expected[offset:offset+4] == bytes(4)
            displacement = target + addend - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=target_name, target=target,
                                    displacement=displacement))
        start = base - text['address']
        assert start >= 0 and text['data'][start:start+len(expected)] == expected
        assert bundle['linked']['bindings'][index]['object_sha256'] == sha(raw)
        rows.append(dict(path=path, exported=name, object_sha256=sha(raw), base=base,
                         bytes=len(expected), original_text_sha256=sha(original['sections']['.text']['data']),
                         linked_text_sha256=sha(bytes(expected)), relocations=relocations,
                         only_declared_rel32_changed=True, same_objects_as_native_prelink=True))
    assert len(rows) == 6 and sum(len(row['relocations']) for row in rows) == 5
    return rows


def build(directory, input_directory, case, subject, bundle, gate, gate_receipt):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
    defines = dict(UV_DIRECTION=case['direction'], UV_FIRST_PTE=RIGHTS[case['pages'][0]],
                   UV_SECOND_PTE=RIGHTS[case['pages'][1]])
    command = ['cc', '-m64', '-c', '-nostdlib', '-fno-pie',
               *(f'-D{key}={value}' for key, value in defines.items()),
               '-Wa,-I,' + str(input_directory), str(FIXTURE), '-o', str(obj)]
    run(*command)
    disassembly = run('objdump', '-dr', obj).decode()
    (directory / 'observer.disassembly').write_text(disassembly)
    assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?)\s*$', disassembly, re.M)
    assert 'handler_pf' not in run('nm', obj).decode()
    transport_paths = [obj, Path(subject['object'])]
    transport_hashes = [sha(obj.read_bytes()), subject['object_sha256']]
    with sealed_objects(transport_paths, transport_hashes) as transport, \
            sealed_objects(bundle['object_paths'], bundle['object_sha256']) as providers:
        payload = gate_bundle(providers['payloads'])
        code, answer, workspace = gate_call(gate, payload)
        (directory / 'guest-prelink-input.bin').write_bytes(payload)
        (directory / 'guest-prelink-output.bin').write_bytes(answer)
        (directory / 'guest-prelink-workspace.bin').write_bytes(workspace)
        assert code == 0 and answer[:8] == b'HIALVO01'
        assert struct.unpack_from('<3Q', answer, 8) == (6, 11, 5)
        records = [record for path in providers['paths'] for record in abi_records(path)]
        assert len(records) == 11 and all(r['contract'] == 1 and r['register_words'] <= 6 for r in records)
        order = struct.unpack_from('<6Q', answer, 32)
        assert sorted(order) == list(range(6)) and len(answer) == 256
        assert not any(answer[80:])
        link = ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                '-T', str(LINKER), '-o', str(elf),
                *map(str, transport['paths']), *map(str, providers['paths'])]
        process = subprocess.run(link, capture_output=True, timeout=30,
                                 pass_fds=transport['descriptors'] + providers['descriptors'])
        (directory / 'link.stdout').write_bytes(process.stdout)
        (directory / 'link.stderr').write_bytes(process.stderr)
        assert process.returncode == 0, process.stderr
        binding = bundle_binding(elf, bundle, providers['payloads'])
        verify_originals(bundle['object_paths'], providers['payloads'])
        verify_originals(transport_paths, transport['payloads'])
        prelink = dict(code=code, native_gate=gate_receipt, objects=6, records=11, relocations=5,
                       admitted_object_sha256=providers['sha256'], memfd_seals=providers['seals'],
                       input_sha256=sha(payload), output_sha256=sha(answer), workspace_sha256=sha(workspace),
                       same_sealed_bytes_admitted_and_linked=True, raw_transport_objects=2,
                       raw_transport_sha256=transport['sha256'], raw_transport_separately_qualified=True)
    assert not run('nm', '-u', elf).strip()
    run('objcopy', '-O', 'elf32-i386', elf, image)
    symbols = bind(elf, image, {'usercopy': subject})
    extents = {name: (symbols[name], size) for name, size in (
        ('pml4', 4096), ('pdpt', 4096), ('kernel_pd', 4096), ('user_pt', 4096),
        ('idt', 4096), ('tss', 104), ('boot_stack', 262144), ('fault_stack', 16384),
        ('user_first', 8192), ('metadata', 256), ('request', 136), ('stage', 4096), ('state', 9024))}
    for name, (base, size) in extents.items():
        assert 0x100000 <= base < base + size <= 0x400000, name
    for name in ('pml4', 'pdpt', 'kernel_pd', 'user_pt', 'user_first', 'user_second'):
        assert symbols[name] % 4096 == 0, ('unaligned physical page', name)
    ordered = sorted((start, start + length, name) for name, (start, length) in extents.items())
    assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))
    text_base, native_text = text_section(elf)
    text_end = text_base + len(native_text)
    assert all(end <= text_base or text_end <= start for start, end, _ in ordered)
    assert symbols['user_second'] - symbols['user_first'] == 4096
    for label, size in (('boot', 262144), ('fault', 16384)):
        assert symbols[label + '_top'] - symbols[label + '_stack'] == size
        assert symbols[label + '_top'] % 16 == 0
    for name, size in (('request', 136), ('stage', 4096), ('state', 9024)):
        assert symbols[name + '_guard'] + 8 == symbols[name]
        assert symbols[name + '_end_guard'] == symbols[name] + size
    assert set(support.EXPORTS).issubset(symbols)
    fixture_inputs = {key: dict(path=str(input_directory / (key + '.bin')),
                               bytes=len(case[key]), sha256=sha(case[key]))
                      for key in support.ROOT_KEYS}
    initial_roots = initial_root_binding(elf, image, symbols, fixture_inputs)
    result = dict(image=str(image), elf=str(elf), image_sha256=sha(image.read_bytes()),
                  elf_sha256=sha(elf.read_bytes()), observer_sha256=sha(obj.read_bytes()),
                  subjects={'usercopy': subject}, symbols=symbols, extents=extents,
                  defines=defines, case=case['name'], prelink=prelink, provider_binding=binding,
                  fixture_inputs=fixture_inputs, initial_root_binding=initial_roots,
                  native_text_extent=dict(address=text_base, bytes=len(native_text)),
                  native_text_disjoint_from_resident_data=True, page_tables_and_user_pages_aligned=True,
                  disjoint_resident_roots=True, disjoint_user_physical_pages=True,
                  assembly_coordinator=True, assembly_pf_copy_or_iret=False,
                  bundle=bundle, compile_command=command)
    (directory / 'build.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def verify_linked(binding):
    assert sha(Path(binding['elf']).read_bytes()) == binding['elf_sha256']
    assert sha(Path(binding['image']).read_bytes()) == binding['image_sha256']
    assert bind(Path(binding['elf']), Path(binding['image']), binding['subjects']) == binding['symbols']
    assert bundle_binding(binding['elf'], binding['bundle']) == binding['provider_binding']
    assert initial_root_binding(binding['elf'], binding['image'], binding['symbols'],
                                binding['fixture_inputs']) == binding['initial_root_binding']


def decode(raw):
    assert raw[:5] == b'UCV01', raw[:80]
    at, result = 5, {}
    for name, size in (('metadata', 256), ('request', 136), ('stage', 4096),
                       ('state', 9024), ('user', 8192), ('guards', 96)):
        result[name] = raw[at:at+size]
        assert len(result[name]) == size
        at += size
    assert at == len(raw), (at, len(raw))
    return result


def observe(qemu, directory, board, binding):
    frames, trace = directory / (board + '.frames'), directory / (board + '.trace')
    verify_linked(binding)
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
    assert process['exit'] == 33 and not process['timeout'], process
    verify_linked(binding)
    raw = frames.read_bytes()
    return dict(process=process, data=decode(raw), events=events(trace.read_text()),
                frames_sha256=sha(raw), trace_sha256=sha(trace.read_bytes()))


def verify(actual, case, binding, shape):
    data, hardware, symbols = actual['data'], actual['events'], binding['symbols']
    meta = struct.unpack('<32Q', data['metadata'])
    assert data['guards'] == struct.pack('<12Q', *([GUARD] * 12)), 'resident guard changed'
    for key in support.ROOT_KEYS:
        assert data[key] == case['expected_' + key], ('complete root differs', case['name'], key)
    assert meta[0] == 1, 'top-level admission entry count'
    assert meta[1] == int(case['commit_called']), 'commit call count'
    assert meta[3] == case['admission_u64'], 'full-width admission result'
    assert meta[4] == int(case['copy_called']), 'copy call count'
    assert meta[5] == (case['copied'] if case['copy_called'] else 0), 'copied prefix'
    assert meta[6] == case['final_u64'], 'full-width final result'
    assert (meta[7], meta[8]) == (symbols['gs_marker'], symbols['kgs_marker'])
    assert meta[9] & 0x80010000 == 0x80010000 and meta[10] == symbols['pml4']
    assert not meta[11] & 0x211000
    assert meta[14] == meta[15] == symbols['boot_top'], 'stack not restored'
    assert meta[16:22] == CANARIES, 'callee-saved register changed'
    assert meta[22] & 0x600 == 0, 'IF or DF set on return'
    assert meta[23] == symbols['native_usercopy'] + shape['pf'], 'wrong native PF entry'
    assert meta[24:26] == (0x18, 0x10) and not any(meta[26:])
    for index, rights in enumerate(case['pages']):
        observed = meta[12 + index]
        if rights == 'none':
            assert observed == 0, ('absent PTE changed', index)
        else:
            wanted = (1 << 63) | symbols['user_first' if index == 0 else 'user_second'] | RIGHTS[rights]
            assert observed & ~0x60 == wanted, ('page rights or frame changed', index)
    assert all(not row['software'] for row in hardware)
    assert len(hardware) == case['page_faults'], ('unexpected exception count', hardware)
    if case['fault'] is None:
        assert meta[2] == 0, 'CR2 changed without a copy fault'
    else:
        fault = case['fault']; row = hardware[0]
        site = 'to_store' if case['direction'] else 'from_load'
        assert (row['vector'], row['cpl'], row['cs'], row['error'], row['rip'], row['cr2']) == (
            14, 0, 0x18, fault['error'], symbols['native_usercopy'] + shape[site], fault['address'])
        assert meta[2] == fault['address']
        registers = row['registers']
        assert (registers['rdi'], registers['rsi'], registers['rdx'], registers['rcx'], registers['r8']) == (
            fault['address'], symbols['stage'] + fault['prefix'], case['copy_count'],
            case['direction'], fault['prefix'])
        assert registers['rsp'] == symbols['boot_top'] - 8
        assert row['cr3'] == symbols['pml4'] and row['rflags'] & 0x600 == 0
    return dict(complete_request_stage_state_user_equal=True, exact_scalar_results=True,
                top_level_admission_calls=meta[0], native_copy_calls=meta[4], native_commit_calls=meta[1],
                recovered_page_faults=case['page_faults'], exact_native_fault_sites=True,
                guards_gs_callee_saved_stack_preserved=True, page_permissions_preserved=True,
                scope='exclusive resident VFS with the fixed-window native transport')


def tool_identity(path):
    path = Path(path).resolve()
    assert path.is_file(), ('missing campaign tool', str(path))
    return dict(path=str(path), sha256=sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'views-compiler-dir', 'subviews-compiler-dir',
                 'core-compiler', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--case', action='append', default=[], help='development-only exact case filter')
    parser.add_argument('--board', action='append', choices=BOARDS, default=[],
                        help='development-only board filter')
    args = parser.parse_args()
    compiler_dir, views_dir, subviews_dir, core, output = (
        path.resolve() for path in (args.compiler_dir, args.views_compiler_dir,
                                   args.subviews_compiler_dir, args.core_compiler, args.output))
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-usercopy-vfs.v1', status='FAIL',
                  full_linux_acceptance='HOLD', general_process_user_memory_qualified=False,
                  assembly_call_coordinator=True, native_syscall_coordinator_qualified=False,
                  privileged_copy_separately_qualified=True, production=True,
                  development_filtered=bool(args.case or args.board), cases=[])
    retained = {}

    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    def remember(path, expected=None):
        path = Path(path)
        value = sha(path.read_bytes())
        assert expected is None or value == expected, ('artifact mismatch', str(path))
        assert path not in retained or retained[path] == value, ('artifact changed', str(path))
        retained[path] = value

    def remember_tree(directory):
        for path in sorted(Path(directory).rglob('*')):
            if path.is_file():
                remember(path)

    try:
        all_cases = support.cases()
        names = {case['name'] for case in all_cases}
        assert set(args.case).issubset(names), ('unknown fixture', sorted(set(args.case) - names))
        assert len(set(args.case)) == len(args.case) and len(set(args.board)) == len(args.board)
        selected = [case for case in all_cases if not args.case or case['name'] in args.case]
        boards = tuple(args.board) if args.board else BOARDS
        assert selected
        qualifications = dict(
            usercopy=usercopy_bootstrap.validate_compiler(compiler_dir),
            views=support.write_build.views.validate_compiler(views_dir),
            subviews=support.write_build.subviews.validate_compiler(subviews_dir))
        core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())
        assert sha(core.read_bytes()) == core_lock['compiler_sha256']
        compiler, views, subviews = (directory / 'compiler-rebuilt-2'
                                     for directory in (compiler_dir, views_dir, subviews_dir))
        qemu = Path(shutil.which(str(args.qemu)) or args.qemu).resolve()
        qemu_binary = Path(shutil.which(str(args.qemu_binary)) or args.qemu_binary).resolve()
        tools = {name: tool_identity(path) for name, path in (
            ('python', Path(sys.executable)), ('usercopy_compiler', compiler),
            ('views_compiler', views), ('subviews_compiler', subviews), ('core_compiler', core),
            ('qemu_launcher', qemu), ('qemu_binary', qemu_binary),
            *((name, Path(shutil.which(name))) for name in ('cc', 'as', 'ld', 'objcopy', 'objdump', 'nm')))}
        paths = source_inputs()
        frozen = identities(paths)
        report.update(compiler_qualifications=qualifications, tools=tools, source_inputs=frozen,
                      qemu_version=run(qemu, '--version').decode().strip(),
                      selected_cases=[case['name'] for case in selected], boards=boards,
                      fixture_manifest=support.manifest(selected), abi=support.abi())
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            remember(target, frozen[str(path.relative_to(ROOT))])
        fixtures = output / 'fixtures'
        assert support.write_fixtures(fixtures) == support.manifest()
        remember_tree(fixtures)
        save()
        bundle = support.build_bundle(subviews, views, core, output / 'vfs-bundle')
        assert bundle['status'] == 'PASS' and bundle['production']
        for source_map in (bundle['write']['inputs'], bundle['read']['source_inputs']):
            assert all(frozen.get(name) == value for name, value in source_map.items()), (
                'provider build source escaped frozen inputs',
                sorted(name for name, value in source_map.items() if frozen.get(name) != value))
        report['native_vfs_build'] = bundle
        report['resident_provider_checks'] = support.validate_native_semantics(bundle, selected)
        remember_tree(output / 'vfs-bundle')
        subject = compile_object(compiler, SOURCE.read_bytes(), output / 'usercopy-object',
                                 alias='native_usercopy')
        lock = json.loads(usercopy_bootstrap.LOCK.read_text())
        assert subject['source_sha256'] == lock['terminal_source_sha256']
        assert subject['native_text_sha256'] == lock['terminal_text_sha256']
        shape = copier.native_shape(subject)
        compiler_report = json.loads((compiler_dir / 'report.json').read_text())
        offsets = compiler_report['usercopy']['offsets']
        for name in ('from_load', 'from_store', 'to_load', 'to_store'):
            assert shape[name] == offsets[name]
        shape['pf'] = offsets['pf']
        (output / 'usercopy-object/disassembly.txt').write_bytes(run('objdump', '-dr', subject['object']))
        report.update(usercopy_subject=subject, usercopy_native_shape=shape)
        remember_tree(output / 'usercopy-object')
        gate_dir = output / 'guest-prelink-gate'
        gate_dir.mkdir()
        gate_library, gate, gate_receipt = load_guest_gate(gate_dir, core)
        report['guest_native_prelink_gate'] = gate_receipt
        remember_tree(gate_dir)
        bindings = []
        save()
        for case in selected:
            directory = output / 'guests' / case['name']
            binding = build(directory, fixtures / case['name'], case, subject, bundle, gate, gate_receipt)
            bindings.append(binding)
            remember_tree(directory)
            for board in boards:
                actual = observe(qemu, directory, board, binding)
                checked = verify(actual, case, binding, shape)
                row = dict(name=case['name'], board=board, operation=case['operation'],
                           status='PASS', checks=checked, hardware_events=actual['events'],
                           metadata=list(struct.unpack('<32Q', actual['data']['metadata'])),
                           roots={key: dict(bytes=len(value), sha256=sha(value))
                                  for key, value in actual['data'].items()},
                           frames_sha256=actual['frames_sha256'], trace_sha256=actual['trace_sha256'],
                           process=actual['process'], image_sha256=binding['image_sha256'],
                           elf_sha256=binding['elf_sha256'])
                (directory / (board + '.observation.json')).write_text(
                    json.dumps(row, indent=2, sort_keys=True) + '\n')
                remember_tree(directory)
                report['cases'].append(row)
                save()
                print(json.dumps(dict(case=case['name'], board=board, status='PASS',
                                      admitted=case['admission_signed'], copied=case['copied'],
                                      final=case['final_signed'], page_faults=case['page_faults'])), flush=True)
        expected_runs = len(selected) * len(boards)
        assert len(report['cases']) == expected_runs
        counts = dict(cases=len(selected), guest_executions=expected_runs,
                      top_level_admission_calls=expected_runs,
                      copy_calls=sum(case['copy_called'] for case in selected) * len(boards),
                      commit_calls=sum(case['commit_called'] for case in selected) * len(boards),
                      recovered_page_faults=sum(case['page_faults'] for case in selected) * len(boards),
                      complete_root_bytes_per_run=sum((136, 4096, 9024, 8192)),
                      ordinary_native_objects=6, ordinary_abi_records=11, ordinary_call_relocations=5)
        if not report['development_filtered']:
            assert tuple(counts[key] for key in ('cases', 'guest_executions', 'copy_calls',
                                                'commit_calls', 'recovered_page_faults')) == (26, 52, 38, 38, 22)
        assert frozen == identities(paths)
        assert tools == {name: tool_identity(row['path']) for name, row in tools.items()}
        assert qualifications == dict(
            usercopy=usercopy_bootstrap.validate_compiler(compiler_dir),
            views=support.write_build.views.validate_compiler(views_dir),
            subviews=support.write_build.subviews.validate_compiler(subviews_dir))
        for case in all_cases:
            for key, value in case.items():
                if isinstance(value, bytes):
                    assert (fixtures / case['name'] / (key + '.bin')).read_bytes() == value
        for binding in bindings:
            verify_linked(binding)
        for path, value in retained.items():
            assert sha(path.read_bytes()) == value, ('retained evidence changed', str(path))
        report.update(status='PASS', counts=counts, all_source_and_tool_inputs_reread=True,
                      all_retained_artifacts_reread=True,
                      artifacts={str(path.relative_to(output)): value for path, value in sorted(retained.items())},
                      full_campaign=not report['development_filtered'])
        print(json.dumps(dict(status='PASS', full_campaign=report['full_campaign'], **counts)), flush=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
