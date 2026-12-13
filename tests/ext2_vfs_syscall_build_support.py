#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sealed native builds for disk import followed by real CPL3 VFS syscalls.

The ordinary VFS graph receives its own native prelink admission. Separately
qualified privilege terminals and the snapshot owner are bound as exact
native text. This module does not claim a general mixed-profile gate.
"""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import ext2_virtio_support as disk
ROOT = disk.ROOT
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_syscall_capture as capture
import bootstrap_hia_user_frame as frame
import build_hia_linux_vfs_dispatch as unified
import build_hia_virtio_snapshot as snapshot
import disk_init_resource_layout as resource_layout
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf as object_elf

sha, identity, image_elf = disk.sha, disk.identity, disk.elf
ENTRY = {
    'capture': ('src/x86_native_syscall_dispatch.hepta', 'native_syscall_capture', 'capture'),
    'setup': ('src/x86_syscall_setup.hepta', 'native_syscall_setup', 'kernel'),
    'gs': ('src/x86_vfs_syscall_gs.hepta', 'native_vfs_syscall_gs', 'kernel'),
    'adapter': ('src/x86_vfs_syscall_frame.hepta', 'native_vfs_syscall_frame', 'core'),
}
ORDINARY = {
    'packet': ('src/x86_vfs_open_packet.hepta', 'views'),
    'staging': ('src/x86_vfs_user_staging.hepta', 'views'),
    'importer': ('src/ext2_vfs_import.hepta', 'subviews'),
}
EXPORTS = {
    'capture': 'native_syscall_capture', 'setup': 'native_syscall_setup',
    'gs': 'native_vfs_syscall_gs', 'adapter': 'native_vfs_syscall_frame',
    'enter': 'native_enter_user', 'snapshot': 'native_vfs_snapshot',
    'importer': 'ext2_vfs_import', 'packet': 'native_vfs_open_packet',
    'stage_in': 'native_vfs_user_stage_in', 'stage_out': 'native_vfs_user_stage_out',
    'dispatch': 'native_linux_vfs_dispatch',
}


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_paths(profile=resource_layout.LEGACY_PROFILE):
    """Inputs can be frozen before any post-build filesystem is authored."""
    paths = {Path(__file__).resolve(), snapshot.SOURCE, snapshot.DRIVER,
             frame.OVERLAY, capture.OVERLAY,
             ROOT / 'src/ext2_readonly.hepta', unified.SOURCE,
             # The dupfd binding checks these complete retained predecessors
             # even though they are not separately compiled provider slots.
             ROOT / 'src/x86_vfs_fcntl_syscalls.hepta',
             ROOT / 'src/x86_vfs_scalar_syscalls.hepta',
             ROOT / 'src/vfs_fd_flags_sidecar.hepta',
             ROOT / 'src/x86_vfs_io_syscalls.hepta',
             ROOT / 'src/vfs_fd_route.hepta',
             ROOT / 'src/x86_guest_io_admit.hepta',
             ROOT / 'compatibility/ext2-readonly-abi.json',
             ROOT / 'compatibility/ext2-vfs-import-abi.json',
             ROOT / 'compatibility/x86-virtio-blk-legacy-abi.json',
             *(ROOT / row[0] for row in ENTRY.values()),
             *(ROOT / row[0] for row in ORDINARY.values()),
             *unified.prelink_input_paths(),
             *ROOT.glob('compatibility/*toolchain-lock.json')}
    paths.update(resource_layout.terminal_source_paths(profile))
    paths.update(path for path, _ in unified.ADAPTERS.values())
    paths.update(module.SOURCE for module, _ in unified.PROVIDERS.values())
    paths.update(path for path, _ in unified.strict.PROVIDERS.values())
    paths.add(unified.strict.SOURCE)
    for module in (unified.vectors, unified.positional_vectors, unified.positional_vectors2):
        paths.update(module.source_paths())
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def _run(output, name, argv, **kwargs):
    process = subprocess.run([str(arg) for arg in argv], capture_output=True,
                             timeout=120, **kwargs)
    (output / (name + '.stdout')).write_bytes(process.stdout)
    (output / (name + '.stderr')).write_bytes(process.stderr)
    write_json(output / (name + '.command.json'),
               dict(argv=[str(arg) for arg in argv], returncode=process.returncode,
                    empty_path=kwargs.get('env') == {'PATH': ''}))
    assert process.returncode == 0, (name, process.returncode, process.stderr)
    return process.stdout


def _compile_standalone(output, source, compiler, symbol, tools):
    """Compile an internally resolved owner, rename only its public f0."""
    output.mkdir()
    (output / 'source.hepta').write_bytes(source)
    copies = [_run(output, f'compile-{i}', [compiler], input=source, env={'PATH': ''})
              for i in range(2)]
    assert copies[0] == copies[1] and copies[0].startswith(b'\x7fELF')
    original, named = output / 'native.o', output / 'named.o'
    original.write_bytes(copies[0])
    assert not _run(output, 'undefined', [tools['nm'], '-u', original]).strip()
    _run(output, 'rename', [tools['objcopy'], '--redefine-sym', 'f0=' + symbol, original, named])
    proof = disk.native_binding(copies[0], named.read_bytes(), symbol)
    return dict(path=str(named), object_sha256=sha(named.read_bytes()),
                native=identity(original), source=identity(output / 'source.hepta'),
                compiler=identity(compiler), export=symbol, native_binding=proof,
                empty_path_identical_compiles=2, adaptation='public ELF symbol name only')


def build(output, args):
    """Build 26 ordinary objects and six separately bound privilege objects.

    args: core_compiler and directories kernel_compiler_dir,
    views_compiler_dir, subviews_compiler_dir, disjoint_compiler_dir,
    capture_compiler_dir, user_frame_compiler_dir. No guest is run here.
    """
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    profile = getattr(args, 'disk_init_resource_profile', resource_layout.LEGACY_PROFILE)
    resource_binding = resource_layout.terminal_binding(profile)
    assert resource_binding['profile'] == profile
    directories = {name: Path(getattr(args, field)).resolve() for name, field in (
        ('kernel', 'kernel_compiler_dir'), ('views', 'views_compiler_dir'),
        ('subviews', 'subviews_compiler_dir'), ('disjoint', 'disjoint_compiler_dir'),
        ('capture', 'capture_compiler_dir'), ('frame', 'user_frame_compiler_dir'))}
    validators = dict(kernel=kernel, views=views, subviews=subviews,
                      disjoint=disjoint, capture=capture, frame=frame)
    qualification = {name: validators[name].validate_compiler(path)
                     for name, path in directories.items()}
    compilers = {name: path / 'compiler-rebuilt-2' for name, path in directories.items()}
    compilers['core'] = Path(args.core_compiler).resolve()
    core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(compilers['core'].read_bytes()) == core_lock['compiler_sha256']
    tools = {name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy')}
    source_ids = {str(path): identity(path) for path in source_paths(profile)}
    for path in source_paths(profile):
        relative = path.relative_to(ROOT) if path.is_relative_to(ROOT) else Path('external') / path.name
        retained = output / 'inputs' / relative
        retained.parent.mkdir(parents=True, exist_ok=True)
        retained.write_bytes(path.read_bytes())
    report = dict(schema='heptakernel.ext2-vfs-syscall-native-build.v1', status='FAIL',
                  runtime_qualified=False, output=str(output), exports=EXPORTS,
                  source_inputs=source_ids, resource_profile=resource_binding, toolchains=qualification,
                  compiler_identities={name: identity(path) for name, path in compilers.items()},
                  tools={name: identity(path) for name, path in tools.items()},
                  ordinary={}, standalone={}, mixed_profile_prelink_claimed=False)
    try:
        parser = (ROOT / 'src/ext2_readonly.hepta').read_bytes()
        importer = (ROOT / ORDINARY['importer'][0]).read_bytes()
        suffix = parser.split(b'\n', 2)[2].replace(b'fn f0(', b'fn ext2_import_probe(', 1)
        assert importer.endswith(suffix), 'retained parser body differs'
        report['retained_parser_body_sha256'] = sha(suffix)
        original = unified.build_bundle(compilers['subviews'], compilers['views'],
                    compilers['core'], output / 'common-vfs',
                    disjoint_compiler_dir=directories['disjoint'])
        report['common_vfs'] = original
        paths = list(original['object_paths'])
        hashes = list(original['prelink']['admitted_object_sha256'])
        assert len(paths) == len(hashes) == 23
        extra = output / 'ordinary-extra'
        extra.mkdir()
        for name, (relative, compiler_profile) in ORDINARY.items():
            source = (ROOT / relative).read_bytes()
            row = unified.strict.compile_twice(compilers[compiler_profile], extra, name, source)
            row.update(original_source=relative, complete_source_unchanged=True)
            report['ordinary'][name] = row
            paths.append(row['path'])
            hashes.append(row['object_sha256'])
        gate = output / 'ordinary-admission'
        gate.mkdir()
        admission = unified.admit_and_link(compilers['core'], gate, list(map(Path, paths)),
                                          expected_object_sha256=hashes)
        assert admission['prelink']['objects'] == 26
        report['ordinary_graph'] = dict(object_paths=paths, object_sha256=hashes,
                                        **admission)
        for name, (relative, symbol, compiler_profile) in ENTRY.items():
            source = (resource_layout.terminal_source(name, profile) if name in ('gs', 'setup')
                      else (ROOT / relative).read_bytes())
            report['standalone'][name] = _compile_standalone(output / name,
                source, compilers[compiler_profile], symbol, tools)
        report['standalone']['enter'] = _compile_standalone(output / 'enter',
            frame.load_overlay().program(), compilers['frame'], EXPORTS['enter'], tools)
        report['standalone']['snapshot'] = _compile_standalone(output / 'snapshot',
            snapshot.compose_source(resource_layout.terminal_source('snapshot', profile),
                                    resource_layout.terminal_source('snapshot_driver', profile)),
            compilers['kernel'], EXPORTS['snapshot'], tools)
        for name, lock in (('capture', capture.LOCK), ('enter', frame.LOCK)):
            assert report['standalone'][name]['native_binding']['text_sha256'] == \
                json.loads(lock.read_bytes())['terminal_text_sha256']
        report['object_paths'] = paths + [row['path'] for row in report['standalone'].values()]
        report['object_sha256'] = hashes + [row['object_sha256'] for row in report['standalone'].values()]
        assert len(report['object_paths']) == 32
        assert qualification == {name: validators[name].validate_compiler(path)
                                 for name, path in directories.items()}
        verify_build(report)
        report.update(status='COMPILED', ordinary_native_prelink_pass=True,
                      every_original_source_reread=True, full_linux_acceptance='HOLD')
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify_build(built):
    profile = built['resource_profile']['profile']
    required = {str(path) for path in resource_layout.terminal_source_paths(profile)}
    assert required <= set(built['source_inputs']), 'resource profile inputs omitted'
    resource_layout.verify_terminals(built['resource_profile'], built['standalone'])
    for value in built['source_inputs'].values():
        assert identity(value['path']) == value
    for collection in ('compiler_identities', 'tools'):
        for value in built[collection].values():
            assert identity(value['path']) == value
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    for value in built['standalone'].values():
        assert identity(value['native']['path']) == value['native']
        assert identity(value['source']['path']) == value['source']
        assert disk.native_binding(Path(value['native']['path']).read_bytes(),
            Path(value['path']).read_bytes(), value['export']) == value['native_binding']


def linked_binding(built, linked, image):
    """Resolve only declared rel32 calls, compare every native text/load byte."""
    verify_build(built)
    files = [Path(linked).read_bytes(), Path(image).read_bytes()]
    parsed = [image_elf(raw) for raw in files]
    assert [p['bits'] for p in parsed] == [64, 32]
    results, previous = [], None
    for raw, final in zip(files, parsed):
        assert final['kind'] == 2 and final['entry'] == final['symbols']['_start']['value']
        allocated = {name: (s['address'], s['size'], s['flags'], s['type'], s['data'])
                     for name, s in final['sections'].items() if s['flags'] & 2}
        if previous is not None:
            assert allocated == previous
        previous = allocated
        loads = [row for row in final['segments'] if row['type'] == 1]
        assert loads and all(row['address'] == row['physical'] for row in loads)
        ordered = sorted(loads, key=lambda row: row['address'])
        assert all(0x100000 <= row['address'] < row['address'] + row['memory_bytes'] <= 0x400000 - 32
                   and row['flags'] in (5, 6) for row in ordered)
        assert all(a['address'] + a['memory_bytes'] <= b['address'] for a, b in zip(ordered, ordered[1:]))
        for name, section in final['sections'].items():
            if not section['flags'] & 2 or not section['size']:
                continue
            start, end = section['address'], section['address'] + section['size']
            owners = [row for row in loads if row['address'] <= start and end <= row['address'] + row['memory_bytes']]
            assert len(owners) == 1, name
            owner = owners[0]
            assert bool(section['flags'] & 1) == bool(owner['flags'] & 2)
            assert not section['flags'] & 4 or owner['flags'] & 1
            if section['type'] != 8:
                offset = owner['offset'] + start - owner['address']
                assert offset + section['size'] <= owner['offset'] + owner['file_bytes']
                assert raw[offset:offset + section['size']] == section['data']
        native = []
        for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
            original_bytes = Path(path).read_bytes()
            assert sha(original_bytes) == digest
            original = object_elf(original_bytes)
            text = original['sections']['.text']
            exports = {name: row for name, row in original['symbols'].items()
                       if row['info'] == 18 and row['section'] == text['index']}
            assert exports
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in exports.items()}
            assert len(bases) == 1
            base = bases.pop()
            wanted = bytearray(text['data'])
            relocations = []
            relocation = original['sections'].get('.rela.text', dict(size=0, data=b''))
            assert all(not row['size'] or name == '.rela.text'
                       for name, row in original['sections'].items() if row['type'] in (4, 9))
            for at in range(0, relocation['size'], 24):
                offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
                target_name = original['records'][info >> 32]['name']
                target = final['symbols'][target_name]['value']
                assert info & 0xffffffff == 4 and addend == -4
                assert 1 <= offset and offset + 4 <= len(wanted)
                assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
                displacement = target + addend - base - offset
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', wanted, offset, displacement)
                relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
            assert disk.block.section_bytes_at(final, base, len(wanted)) == wanted
            native.append(dict(path=path, object_sha256=digest, text_base=base,
                text_bytes=len(wanted), original_text_sha256=sha(text['data']),
                loaded_text_sha256=sha(wanted), exports={name: final['symbols'][name]['value'] for name in exports},
                relocations=relocations))
        results.append(dict(bits=final['bits'], native=native, load_segments=loads))
    assert results[0]['native'] == results[1]['native']
    assert sum(len(row['relocations']) for row in results[0]['native']) == \
        built['ordinary_graph']['prelink']['relocations']
    return dict(images=results, all_native_text_bytes_bound=True,
                allocated_sections_identical=True, loaded_bytes_checked=True,
                ordinary_prelink_object_count=26, separately_bound_privilege_objects=6,
                mixed_profile_prelink_claimed=False)


def link_native(output, observer, linker, built):
    """Link exact sealed inputs and return the final ELF64/ELF32 identities."""
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as native:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked,
            *boot['paths'], *native['paths']], pass_fds=boot['descriptors'] + native['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], native['payloads'])
        sealing = dict(objects=len(native['paths']), object_sha256=native['sha256'],
                       seals=native['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id,
                  linker=linker_id, sealed_inputs=sealing, executable_binding=proof,
                  image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
