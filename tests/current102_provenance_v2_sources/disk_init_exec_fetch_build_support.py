# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit native init-file coordination with the exact retained ext2 parser."""
from __future__ import annotations
import json
from pathlib import Path
import re
import struct
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec-fetch qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import author_disk_init_exec_fetch as author
import bootstrap_hia_link_disjoint as disjoint
import disk_init_usercopy_runtime_build_support as base
import ext2_vfs_disk_exec_build_support as disk_exec
from hia_link_views_support import abi_records

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
PARSER = disk_exec.PROVIDERS['parser']
PARSER_EXPORT = disk_exec.EXPORTS['parser']
EXPORTS = {**base.EXPORTS, 'exec_fetch': EXPORT}
SCHEMA = 'heptakernel.disk-init-exec-fetch-runtime-native-build.v1'


def own_source_paths():
    return {SOURCE, ABI, PARSER, Path(author.__file__).resolve(), Path(__file__).resolve()}


def source_paths():
    return sorted(set(base.source_paths()) | own_source_paths())


def binding():
    source, contract_bytes = author.compose()
    assert SOURCE.read_bytes() == source and ABI.read_bytes() == contract_bytes
    contract = json.loads(contract_bytes)
    assert contract['parser_call_sites'] == source.count(b'"function":"native_disk_exec_parser"') == 2
    functions = re.findall(rb'^fn ([A-Za-z_0-9]+)\(', source, re.M)
    assert len(functions) == len(set(functions)) == 7
    assert all(name == EXPORT.encode() or name.startswith(b'fetch_') for name in functions)
    parser = disk_exec.adapted_source('parser', PARSER.read_bytes())
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
        parser_source=identity(PARSER), adapted_parser_source_sha256=sha(parser),
        complete_parser_body_unchanged=True, parser_profile='hepta.hia.program.link-views.v1')


def retained_parser(original):
    candidates = []
    for path, digest in zip(original['object_paths'], original['object_sha256'], strict=True):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        if '.hia.abi' not in object_elf(raw)['sections']:
            continue
        records = abi_records(Path(path))
        if any(row['kind'] == 2 and row['name'] == PARSER_EXPORT for row in records):
            candidates.append((Path(path), digest, records))
    assert len(candidates) == 1
    path, digest, records = candidates[0]
    assert len(records) == 1 and records[0]['kind'] == 2
    source = path.with_suffix('.hepta')
    assert source.read_bytes() == disk_exec.adapted_source('parser', PARSER.read_bytes())
    return dict(object=identity(path), source=identity(source), records=records,
        retained_index=original['object_paths'].index(str(path)), complete_object_preserved=True)


def build_coordinator(output, args, original):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    inputs = {str(path): identity(path) for path in own_source_paths()}
    bound = binding(); parser = retained_parser(original)
    directory = Path(args.disjoint_compiler_dir).resolve()
    qualification = disjoint.validate_compiler(directory)
    compiler = directory/'compiler-rebuilt-2'; compiler_id = identity(compiler)
    core = Path(args.core_compiler).resolve(); core_id = identity(core)
    lock = json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert core_id['sha256'] == lock['compiler_sha256']
    objects = output/'objects'; objects.mkdir()
    native = unified.strict.compile_twice(compiler, objects, 'exec-fetch', SOURCE.read_bytes())
    native.update(source_identity=identity(objects/'exec-fetch.hepta'),
        compile_outputs=[identity(objects/f'exec-fetch.compile-{i}.stdout') for i in range(2)],
        compile_stderr=[identity(objects/f'exec-fetch.compile-{i}.stderr') for i in range(2)])
    paths = [native['path'], parser['object']['path']]
    hashes = [native['object_sha256'], parser['object']['sha256']]
    admission = output/'admission'; admission.mkdir()
    graph = unified.admit_and_link(core, admission, list(map(Path, paths)),
        exported=EXPORT, expected_object_sha256=hashes)
    report = dict(schema='heptakernel.disk-init-exec-fetch-native.v1', status='COMPILED',
        binding=bound, native=native, retained_parser=parser,
        graph=dict(object_paths=paths, object_sha256=hashes, **graph),
        compiler=compiler_id, compiler_qualification=qualification, core_compiler=core_id,
        source_inputs=inputs, runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD',
        gate_files={name: identity(admission/name) for name in
            ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')},
        shared_library=identity(graph['linked']['path']))
    verify_coordinator(report, original)
    write_json(output/'report.json', report)
    return report


def verify_coordinator(built, original):
    assert built['schema'] == 'heptakernel.disk-init-exec-fetch-native.v1' and built['status'] == 'COMPILED'
    assert built['binding'] == binding()
    assert built['retained_parser'] == retained_parser(original)
    row, graph = built['native'], built['graph']
    for name, receipt in built['source_inputs'].items(): assert identity(name) == receipt
    assert set(built['source_inputs']) == {str(path) for path in own_source_paths()}
    for field in ('compiler', 'core_compiler', 'shared_library'):
        assert identity(built[field]['path']) == built[field]
    qualification = disjoint.validate_compiler(Path(built['compiler']['path']).parent)
    assert qualification == built['compiler_qualification']
    assert row['compiler_sha256'] == built['compiler']['sha256']
    assert row['empty_PATH_identical_compiles'] == 2
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256'] and row['source_sha256'] == sha(SOURCE.read_bytes())
    assert identity(row['source_identity']['path']) == row['source_identity']
    assert Path(row['source_identity']['path']).read_bytes() == SOURCE.read_bytes()
    for receipt in row['compile_outputs']:
        assert identity(receipt['path']) == receipt and Path(receipt['path']).read_bytes() == raw
    for receipt in row['compile_stderr']:
        assert identity(receipt['path']) == receipt and receipt['bytes'] == 0
    parsed = object_elf(raw); text = parsed['sections']['.text']['data']
    assert (sha(text), len(text)) == (row['text_sha256'], row['text_bytes'])
    assert abi_records(Path(row['path'])) == row['abi']
    assert graph['object_paths'] == [row['path'], built['retained_parser']['object']['path']]
    assert graph['object_sha256'] == [row['object_sha256'], built['retained_parser']['object']['sha256']]
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 3, 2, 24, 0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'), ('gate-workspace.bin', 'workspace_sha256')):
        receipt = built['gate_files'][name]
        assert identity(receipt['path']) == receipt and receipt['sha256'] == gate[field]
    assert built['shared_library']['path'] == graph['linked']['path']
    assert built['shared_library']['sha256'] == graph['linked']['shared_sha256']
    assert built['runtime_qualified'] is False and built['guest_executions'] == 0
    assert built['full_linux_acceptance'] == 'HOLD'
    return built


def build(output, args):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output/'usercopy-runtime', args)
        fetch = build_coordinator(output/'exec-fetch', args, original)
        sources = dict(original['source_inputs'])
        for name, receipt in fetch['source_inputs'].items():
            assert name not in sources or sources[name] == receipt
            sources[name] = receipt
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            exec_fetch_predecessor_storage='sha256-bound-json-report',
            preserved_usercopy_runtime_report=identity(output/'usercopy-runtime/report.json'),
            exec_fetch=fetch, exec_fetch_report=identity(output/'exec-fetch/report.json'),
            source_inputs=sources, exports=EXPORTS,
            object_paths=original['object_paths']+[fetch['native']['path']],
            object_sha256=original['object_sha256']+[fetch['native']['object_sha256']],
            base_native_object_count=77,new_native_object_count=1,linked_object_count=78,
            new_object_paths=[fetch['native']['path']],new_object_sha256=[fetch['native']['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes']+[2],
            exec_fetch_added_object_count=1, exec_fetch_existing_objects_unchanged=77,
            init_acquisition_owned_by_hia=True, assembly_parser_adapter_calls=0)
        base.base.base._snapshot(output, sources)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output/'report.json', report)
    return report


def read_preserved_runtime(built):
    """Hash the exact byte buffer parsed as the immutable predecessor receipt."""
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    assert built['exec_fetch_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_usercopy_runtime_native' not in built
    receipt = built['preserved_usercopy_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output'])/'usercopy-runtime/report.json').resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() == path.parent
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 77
    return original


def verify_build(built, *, _v2):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original, fetch = _v2.predecessor('disk_init_exec_fetch_build_support', built), built['exec_fetch']
    _v2.verify_child('disk_init_usercopy_runtime_build_support', original); verify_coordinator(fetch, original)
    for field, content in (('exec_fetch_report', fetch),):
        assert identity(built[field]['path']) == built[field]
        assert json.loads(Path(built[field]['path']).read_bytes()) == content
    sources = {**original['source_inputs'], **fetch['source_inputs']}
    assert built['source_inputs'] == sources
    for name, receipt in sources.items():
        assert identity(name) == receipt
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes()) == receipt['sha256']
    assert built['object_paths'] == original['object_paths']+[fetch['native']['path']]
    assert built['object_sha256'] == original['object_sha256']+[fetch['native']['object_sha256']]
    assert len(original['object_paths']) == 77
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 78
    assert built['exports'] == EXPORTS and built['ordinary_graph_sizes'] == original['ordinary_graph_sizes']+[2]
    assert built['exec_fetch_added_object_count'] == 1 and built['exec_fetch_existing_objects_unchanged'] == 77
    assert (built['base_native_object_count'],built['new_native_object_count'])==(77,1)
    assert built['new_object_paths']==[fetch['native']['path']]
    assert built['new_object_sha256']==[fetch['native']['object_sha256']]
    assert built['init_acquisition_owned_by_hia'] is True and built['assembly_parser_adapter_calls'] == 0
    replaced = {'schema','output','source_inputs','exports','object_paths','object_sha256',
                'linked_object_count','ordinary_graph_sizes','base_native_object_count','new_native_object_count',
                'new_object_paths','new_object_sha256'}
    for name, value in original.items():
        if name not in replaced: assert built[name] == value, name
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def fetch_text_binding(built, final):
    row = built['exec_fetch']['native']; raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    parsed = object_elf(raw); section = parsed['sections']['.text']
    exports = {name: value for name, value in parsed['symbols'].items()
        if value['info'] == 18 and value['section'] == section['index']}
    assert set(exports) == {EXPORT}
    address = final['symbols'][EXPORT]['value']-exports[EXPORT]['value']
    wanted = bytearray(section['data']); relocations = []
    relocation = parsed['sections']['.rela.text']
    assert relocation['size'] == 48
    assert all(not value['size'] or name == '.rela.text' for name, value in parsed['sections'].items() if value['type'] in (4,9))
    for at in range(0, relocation['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
        assert info & 0xffffffff == 4 and addend == -4
        assert 1 <= offset and offset+4 <= len(wanted)
        assert wanted[offset-1] == 0xe8 and wanted[offset:offset+4] == bytes(4)
        target_name = parsed['records'][info >> 32]['name']; assert target_name == PARSER_EXPORT
        target = final['symbols'][target_name]['value']; displacement = target+addend-address-offset
        assert -(1<<31) <= displacement < 1<<31
        struct.pack_into('<i', wanted, offset, displacement)
        relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
    assert disk.block.section_bytes_at(final, address, len(wanted)) == wanted
    return dict(path=row['path'], object_sha256=row['object_sha256'], text_base=address,
        text_bytes=len(wanted), original_text_sha256=sha(section['data']), loaded_text_sha256=sha(wanted),
        exports={EXPORT: final['symbols'][EXPORT]['value']}, relocations=relocations)


def linked_binding(built, linked, image, *, _v2):
    _v2.require_qualified('disk_init_exec_fetch_build_support', built)
    previous = _v2.bind_child('disk_init_usercopy_runtime_build_support', _v2.predecessor('disk_init_exec_fetch_build_support', built), linked, image)
    images, added = [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes()); assert final['bits'] == retained['bits']
        row = fetch_text_binding(built, final); added.append(row)
        images.append({**retained, 'native': retained['native']+[row]})
    assert added[0] == added[1] and all(len(row['native']) == 78 for row in images)
    return dict(previous, images=images, preserved_usercopy_runtime_binding=previous,
        base_native_object_count=77,new_native_object_count=1,total_native_object_count=78,
        exec_fetch_existing_objects_unchanged=77,
        exec_fetch_complete_added_native_text_bound=True, exec_fetch_closed_graph_objects=2,
        exec_fetch_parser_object_preserved=True, exec_fetch_binding=built['exec_fetch']['binding'])


def link_native(output, observer, linker, built):
    verify_build(built)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output/'guest.elf', output/'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
         sealed_objects(built['object_paths'], built['object_sha256']) as native:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked, *boot['paths'], *native['paths']],
            pass_fds=boot['descriptors']+native['descriptors'])
        verify_originals([observer], boot['payloads']); verify_originals(built['object_paths'], native['payloads'])
        sealing = dict(objects=78, object_sha256=native['sha256'], seals=native['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id,
        linker=linker_id, sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json', result)
    return result
