#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the native resident bridge over frozen providers and entry objects.

The ordinary graph has 27 objects, 62 ABI records and 40 rel32 calls. Six
independently qualified entry/device objects are linked separately. Their
33-object kernel composition does not claim a mixed-profile native gate.
"""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import ext2_vfs_syscall_build_support as baseline

ROOT = baseline.ROOT
resource_layout = baseline.resource_layout
PACKAGE_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_SOURCE = PACKAGE_ROOT/'src/x86_vfs_resident_bridge.hepta'
BRIDGE_ABI = PACKAGE_ROOT/'compatibility/x86-vfs-resident-bridge-abi.json'
EXPORTS = {**baseline.EXPORTS, 'bridge': 'native_vfs_resident_bridge'}
sha, identity, image_elf = baseline.sha, baseline.identity, baseline.image_elf
disk, object_elf = baseline.disk, baseline.object_elf
sealed_objects, verify_originals = baseline.sealed_objects, baseline.verify_originals
_run, write_json = baseline._run, baseline.write_json


def source_paths(profile=resource_layout.LEGACY_PROFILE):
    return sorted(set(baseline.source_paths(profile)) | {
        Path(__file__).resolve(), BRIDGE_SOURCE, BRIDGE_ABI})


def load_abi():
    abi=json.loads(BRIDGE_ABI.read_bytes())
    assert abi['schema']=='heptakernel.x86-vfs-resident-bridge-abi.v1'
    assert abi['source']=='src/x86_vfs_resident_bridge.hepta'
    assert abi['source_sha256']==sha(BRIDGE_SOURCE.read_bytes())
    assert abi['profile']=='hepta.hia.program.disjoint.v1'
    assert abi['export']==EXPORTS['bridge'] and abi['result']=='u64'
    assert abi['exact_root_bytes']==[128,4096,13536]
    assert abi['arguments']==['saved:readbuf','user:mutbuf','context:mutbuf']
    regions=abi['context_regions']
    assert [(regions[n]['offset'],regions[n]['bytes']) for n in ('namespace','packet','arena','state')]==[
        (0,96),(96,224),(320,4192),(4512,9024)]
    assert abi['ordinary_graph_objects']==27 and abi['ordinary_prelink_capacity']==32
    assert abi['ordinary_abi_records']==62 and abi['ordinary_rel32_calls']==40
    assert not abi['frame_adapter_inside_bridge'] and not abi['mixed_profile_prelink_claimed']
    return abi


def build(output,args):
    """Same compiler arguments as the frozen syscall build; no guest execution."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    profile=getattr(args,'disk_init_resource_profile',resource_layout.LEGACY_PROFILE)
    sources={str(path):identity(path) for path in source_paths(profile)}
    report=dict(schema='heptakernel.ext2-vfs-bridge-native-build.v1',status='FAIL',
                output=str(output),runtime_qualified=False,mixed_profile_prelink_claimed=False)
    try:
        abi=load_abi()
        original=baseline.build(output/'baseline',args)
        assert original['resource_profile']['profile']==profile
        for path,row in original['source_inputs'].items():
            assert path not in sources or sources[path]==row
            sources[path]=row
        report.update({key:value for key,value in original.items() if key not in (
            'schema','status','output','source_inputs','exports','object_paths','object_sha256',
            'ordinary_graph','ordinary','ordinary_native_prelink_pass','every_original_source_reread')})
        report.update(source_inputs=sources,exports=EXPORTS,abi=abi,
            abi_identity=identity(BRIDGE_ABI),bridge_source_identity=identity(BRIDGE_SOURCE),
            baseline_build_report=identity(output/'baseline/report.json'),
            baseline_verifier_source=identity(Path(baseline.__file__).resolve()))
        compiled=output/'bridge';compiled.mkdir()
        compiler=Path(original['compiler_identities']['disjoint']['path'])
        source=BRIDGE_SOURCE.read_bytes()
        native=baseline.unified.strict.compile_twice(compiler,compiled,'bridge',source)
        native.update(original_source='src/x86_vfs_resident_bridge.hepta',
                      complete_source_unchanged=True,exported=EXPORTS['bridge'])
        report['ordinary']={**original['ordinary'],'bridge':native}
        paths=list(original['ordinary_graph']['object_paths'])+[native['path']]
        hashes=list(original['ordinary_graph']['object_sha256'])+[native['object_sha256']]
        admission_dir=output/'ordinary-admission';admission_dir.mkdir()
        admission=baseline.unified.admit_and_link(Path(original['compiler_identities']['core']['path']),
            admission_dir,list(map(Path,paths)),exported=EXPORTS['bridge'],expected_object_sha256=hashes)
        assert (admission['prelink']['objects'],admission['prelink']['records'],
                admission['prelink']['relocations'])==(27,62,40)
        report['ordinary_graph']=dict(object_paths=paths,object_sha256=hashes,**admission)
        report['object_paths']=paths+[row['path'] for row in report['standalone'].values()]
        report['object_sha256']=hashes+[row['object_sha256'] for row in report['standalone'].values()]
        report.update(ordinary_object_count=len(paths),standalone_object_count=len(report['standalone']),
                      linked_object_count=len(report['object_paths']))
        for index,(path,row) in enumerate(sorted(sources.items())):
            original_path=Path(path)
            relative=original_path.relative_to(ROOT) if original_path.is_relative_to(ROOT) else \
                Path('external')/str(index).zfill(3)/original_path.name
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            data=original_path.read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        verify_build(report)
        report.update(status='COMPILED',ordinary_native_prelink_pass=True,
                      every_original_source_reread=True,full_linux_acceptance='HOLD')
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        write_json(output/'report.json',report)
    return report


def verify_build(built):
    baseline.verify_build(built)
    assert identity(built['baseline_build_report']['path'])==built['baseline_build_report']
    original=json.loads(Path(built['baseline_build_report']['path']).read_bytes())
    assert built['resource_profile']==original['resource_profile']
    assert built['standalone']==original['standalone']
    assert identity(built['baseline_verifier_source']['path'])==built['baseline_verifier_source']
    assert identity(built['abi_identity']['path'])==built['abi_identity']
    assert identity(built['bridge_source_identity']['path'])==built['bridge_source_identity']
    assert load_abi()==built['abi']
    graph=built['ordinary_graph']
    assert len(graph['object_paths'])==len(graph['object_sha256'])==27
    assert (graph['prelink']['objects'],graph['prelink']['records'],graph['prelink']['relocations'])==(27,62,40)
    assert len(built['standalone'])==6
    assert len(built['object_paths'])==len(built['object_sha256'])==33
    assert (built['ordinary_object_count'],built['standalone_object_count'],built['linked_object_count'])==(27,6,33)


# The following byte/load/sealed validation bodies are retained from the frozen
# baseline. Linked metadata reports the actual admitted graph and object counts.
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
                ordinary_prelink_object_count=len(built['ordinary_graph']['object_paths']), separately_bound_privilege_objects=len(built['standalone']),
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
