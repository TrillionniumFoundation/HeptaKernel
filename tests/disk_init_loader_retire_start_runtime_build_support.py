#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append the released loader-retirement owner to the complete runtime102 graph.

The original 102 objects and all ordinary, bootcall and timercall admission
checks remain required. Only the new import-free kernel object is compiled
here. The original retirement object remains separately bound in the image.
"""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement native image checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_timer_activate_runtime_build_support as base
import disk_init_loader_retire_start_build_support as component
import disk_init_loader_retire_start_layout as layout
import disk_init_bootcall_runtime_binding as bootcall
from disk_init_import_start_build_support import python_closure

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
SOURCE, ABI, EXPORT = component.SOURCE, component.ABI, component.EXPORT
EXPORTS = {**base.EXPORTS, 'loader_retire_start': EXPORT}
SCHEMA = 'heptakernel.disk-init-loader-retire-start-runtime-native-build.v1'
RUNTIME_ABI = ROOT / 'compatibility/disk-init-loader-retire-start-runtime-abi.json'


def integration_binding():
    return layout.integration_binding()


def own_source_paths():
    return python_closure([Path(__file__).resolve()]) | {
        SOURCE, ABI, RUNTIME_ABI, component.ORIGINAL, component.legacy.ABI,
        component.standalone.kernel.LOCK, component.stack.POLICY,
        ROOT / 'arch/x86_64/disk_init_loader_retire_start_boot.S'}


def source_paths():
    return sorted(set(base.source_paths()) | own_source_paths())


def merged_sources(original):
    result = dict(original['source_inputs'])
    for path in own_source_paths():
        row = identity(path)
        assert str(path) not in result or result[str(path)] == row
        result[str(path)] = row
    return result


def retained_provider(original):
    row = original['standalone']['loader_alias_retire']
    assert row['export'] == component.ORIGINAL_EXPORT
    assert original['object_paths'].count(row['path']) == 1
    assert original['object_sha256'][original['object_paths'].index(row['path'])] == row['object_sha256']
    assert row['compiler'] == original['compiler_identities']['kernel']
    assert Path(row['source']['path']).read_bytes() == component.ORIGINAL.read_bytes()
    return row


def measure_component(wrapper, original):
    old = retained_provider(original)
    decoder = Path(shutil.which('objdump')).resolve()
    decoder_identity = identity(decoder)
    proofs = {
        'original': component.native_stack(old['path'], component.ORIGINAL_EXPORT, decoder),
        'wrapper': component.native_stack(wrapper['path'], EXPORT, decoder)}
    preserved = component.original_native_bodies(old['path'], wrapper['path'], proofs)
    assert identity(decoder) == decoder_identity
    return dict(stacks=proofs, original_native_bodies=preserved, objdump=decoder_identity,
        original_retirement=old, privileged_wrapper_host_entries=0,
        original_retirement_host_entries=0, guest_executions=0)


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output / 'timer-activate-runtime', args)
        binding = component.source_binding()
        compiler = original['compiler_identities']['kernel']
        qualification = component.standalone.kernel.validate_compiler(Path(compiler['path']).parent)
        assert qualification == original['toolchains']['kernel']
        assert compiler['sha256'] == component.COMPILER_SHA256
        tools = {name: Path(row['path']) for name, row in original['tools'].items()}
        wrapper = component.standalone._compile_standalone(output / 'loader-retire-start',
            SOURCE.read_bytes(), Path(compiler['path']), EXPORT, tools)
        measured = measure_component(wrapper, original)
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            preserved_timer_activate_runtime_report=identity(output / 'timer-activate-runtime/report.json'),
            loader_retire_start=wrapper, loader_retire_start_source_binding=binding,
            loader_retire_start_integration_binding=integration_binding(),
            loader_retire_start_measurement=measured,
            source_inputs=merged_sources(original), exports=EXPORTS,
            object_paths=original['object_paths'] + [wrapper['path']],
            object_sha256=original['object_sha256'] + [wrapper['object_sha256']],
            base_native_object_count=102, new_native_object_count=1, linked_object_count=103,
            new_object_paths=[wrapper['path']], new_object_sha256=[wrapper['object_sha256']],
            loader_retire_start_compiler_invocations=2,
            loader_retire_start_existing_objects_unchanged=102,
            loader_retire_start_additional_compiler_profiles=0,
            loader_retire_start_ordinary_graphs_added=0,
            loader_retire_start_privileged_host_entries=0,
            loader_retire_start_runtime_qualified=False)
        for name, row in report['source_inputs'].items():
            path = Path(name)
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = path.read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def read_preserved_runtime(built):
    receipt = built['preserved_timer_activate_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'timer-activate-runtime/report.json').resolve()
    assert identity(path) == receipt
    original = json.loads(path.read_bytes())
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() == path.parent
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 102
    return original


def verify_build(built):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original = read_preserved_runtime(built)
    base.verify_build(original)
    wrapper = built['loader_retire_start']
    assert built['loader_retire_start_source_binding'] == component.source_binding()
    assert built['loader_retire_start_integration_binding'] == integration_binding()
    component._verify_compile(wrapper, SOURCE.read_bytes(), EXPORT, original['compiler_identities']['kernel'])
    assert built['loader_retire_start_measurement'] == measure_component(wrapper, original)
    assert built['source_inputs'] == merged_sources(original)
    for name, row in built['source_inputs'].items():
        assert identity(name) == row
        assert (Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)).read_bytes() == Path(name).read_bytes()
    assert built['object_paths'] == original['object_paths'] + [wrapper['path']]
    assert built['object_sha256'] == original['object_sha256'] + [wrapper['object_sha256']]
    assert len(set(built['object_paths'])) == built['linked_object_count'] == 103
    assert built['exports'] == EXPORTS
    assert (built['base_native_object_count'], built['new_native_object_count']) == (102, 1)
    assert built['new_object_paths'] == [wrapper['path']]
    assert built['new_object_sha256'] == [wrapper['object_sha256']]
    assert built['loader_retire_start_compiler_invocations'] == 2
    assert built['loader_retire_start_existing_objects_unchanged'] == 102
    assert built['loader_retire_start_additional_compiler_profiles'] == built['loader_retire_start_ordinary_graphs_added'] == 0
    assert built['loader_retire_start_privileged_host_entries'] == 0
    assert built['loader_retire_start_runtime_qualified'] is False
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'linked_object_count', 'base_native_object_count', 'new_native_object_count',
        'new_object_paths', 'new_object_sha256'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    parsed = object_elf(Path(wrapper['path']).read_bytes())
    assert not {'.hia.abi', '.hia.babi', '.hia.tabi'} & set(parsed['sections'])
    assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
    assert wrapper['path'] not in original['object_paths']
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def bootcall_inputs(built):
    previous = base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.require_extension(previous,
        bootcall.make_inputs(built['object_paths'], built['object_sha256'], previous['callers']))


def wrapper_text_binding(built, final):
    row = built['loader_retire_start']
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    parsed = object_elf(raw)
    text = parsed['sections']['.text']
    assert not {'.hia.abi', '.hia.babi', '.hia.tabi'} & set(parsed['sections'])
    assert all(not section['size'] for section in parsed['sections'].values() if section['type'] in (4, 9))
    exports = {name: symbol for name, symbol in parsed['symbols'].items()
        if symbol['info'] == 18 and symbol['section'] == text['index']}
    assert set(exports) == {EXPORT}
    old, new = exports[EXPORT], final['symbols'][EXPORT]
    assert (old['info'], old['other'], old['size']) == (new['info'], new['other'], new['size'])
    assert new['section'] == final['sections']['.text']['index']
    address = new['value'] - old['value']
    assert disk.block.section_bytes_at(final, address, len(text['data'])) == text['data']
    return dict(path=row['path'], object_sha256=row['object_sha256'], text_base=address,
        text_bytes=len(text['data']), original_text_sha256=sha(text['data']),
        loaded_text_sha256=sha(text['data']), exports={EXPORT: new['value']}, relocations=[])


def linked_binding(built, linked, image):
    verify_build(built)
    original = read_preserved_runtime(built)
    inputs = bootcall_inputs(built)
    # The unchanged 101-object binding admits extensions explicitly and checks
    # all ordinary/bootcall contributors across the complete 103-object list.
    previous = base.base.linked_binding(base.read_preserved_runtime(original), linked, image,
        bootcall_inputs=inputs)
    images, metadata, wrappers = [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits'] and len(retained['native']) == 101
        timer = base.timercall.bind_image(built['object_paths'], built['object_sha256'],
            original['timer_activate']['caller'], original['timer_activate_selected_provider'], final)
        assert timer['contributor_object_index'] == 101 and timer['object_inventory_count'] == 103
        assert [row for row in retained['native'] if base.TIMER in row['exports']] == [timer['provider']]
        wrapper = wrapper_text_binding(built, final)
        rows = retained['native'] + [timer['caller'], wrapper]
        spans = sorted((row['text_base'], row['text_base'] + row['text_bytes']) for row in rows)
        assert len(rows) == len({row['path'] for row in rows}) == 103
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
        images.append({**retained, 'native': rows})
        metadata.append(timer)
        wrappers.append(wrapper)
    assert [row['bits'] for row in images] == [64, 32]
    assert metadata[0] == metadata[1] and wrappers[0] == wrappers[1]
    ordinary = previous['ordinary_metadata_aggregate']
    assert ordinary['object_inventory_count'] == 103
    assert {101, 102} <= set(ordinary['objects_without_ordinary_metadata'])
    assert ordinary['metadata_blocks'][-1]['object_index'] == 100
    assert previous['bootcall_aggregate']['object_inventory_count'] == 103
    return dict(previous, images=images, base_native_object_count=102, new_native_object_count=1,
        total_native_object_count=103, timer_activate_existing_objects_unchanged=101,
        timer_activate_complete_added_native_text_bound=True, timer_activate_original_provider_shared=True,
        timer_activate_metadata_binding=metadata[0],
        timer_activate_integration_binding=base.integration_binding(),
        timer_activate_ordinary_metadata_unchanged=True, timer_activate_bootcall_metadata_unchanged=True,
        timer_activate_mixed_native_prelink_gate_claimed=False, timer_activate_runtime_qualified=False,
        loader_retire_start_existing_objects_unchanged=102,
        loader_retire_start_complete_added_native_text_bound=True,
        loader_retire_start_native_text=wrappers[0],
        loader_retire_start_integration_binding=integration_binding(),
        loader_retire_start_metadata_contributions=0, loader_retire_start_runtime_qualified=False)


def link_native(output, observer, linker, built):
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as objects:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked, *boot['paths'], *objects['paths']],
            pass_fds=boot['descriptors'] + objects['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], objects['payloads'])
        sealing = dict(objects=103, object_sha256=objects['sha256'], seals=objects['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
