#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native disk ELF loading to the frozen resident VFS syscall bridge.

Five body-preserving link-views adapters extend the ordinary graph from 27
to 32 objects. The locked native gate admits those 32 objects only; six
separately bound entry/device owners bring the kernel link to 38 objects.
The new load wrapper publishes four ELF header fields only after complete
admission. Page placement and AT_PHDR mapping remain explicit caller policy.
"""
from __future__ import annotations
import json
from pathlib import Path
import re
import struct
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import ext2_vfs_bridge_build_support as bridge
import ext2_exec_support as elf_providers

ROOT = bridge.ROOT
resource_layout = bridge.resource_layout
EXPORTS = {**bridge.EXPORTS,
    'parser': 'native_disk_exec_parser', 'load': 'native_disk_exec_load',
    'plan': 'native_disk_exec_plan', 'fill': 'native_disk_exec_fill',
    'stack': 'native_disk_exec_stack'}
PROVIDERS = {'parser': ROOT/'src/ext2_readonly.hepta',
    **{name: ROOT/'src'/(stem+'.hepta') for name,stem in elf_providers.HELPERS.items()}}
PROVIDERS['load'] = ROOT/'src/elf64_load_metadata.hepta'
METADATA_ABI = ROOT/'compatibility/elf64-load-metadata-abi.json'
ADMISSION_SOURCE = ROOT/'src/elf64_load_segments.hepta'
PROFILE = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
sha, identity, image_elf = bridge.sha, bridge.identity, bridge.image_elf
disk, object_elf = bridge.disk, bridge.object_elf
sealed_objects, verify_originals = bridge.sealed_objects, bridge.verify_originals
_run, write_json = bridge._run, bridge.write_json
unified = bridge.baseline.unified


def source_paths(profile=resource_layout.LEGACY_PROFILE):
    """Freeze all providers, adaptation code and existing native-link inputs."""
    return sorted(set(bridge.source_paths(profile)) | {
        Path(__file__).resolve(), Path(elf_providers.__file__).resolve(),
        Path(elf_providers.elf_oracle.__file__).resolve(),
        METADATA_ABI, ADMISSION_SOURCE, *PROVIDERS.values()})


def load_abi():
    abi=json.loads(METADATA_ABI.read_bytes())
    raw=PROVIDERS['load'].read_bytes();original=ADMISSION_SOURCE.read_bytes()
    assert abi['schema']=='heptakernel.elf64-load-metadata-abi.v1'
    assert abi['source']=='src/elf64_load_metadata.hepta' and abi['source_sha256']==sha(raw)
    assert abi['profile']=='hepta.hia.program.link-views.v1'
    assert abi['export']=='elf64_load_metadata' and abi['result']=='u32'
    assert abi['arguments']==['image:readbuf','reply:mutbuf','scratch:mutbuf']
    assert abi['reply_bytes']==32 and abi['status']['bad_reply_length']==32
    assert [(r['name'],r['offset'],r['type'],r['encoding']) for r in abi['reply_fields']]==[
        (name,index*8,'u64','little-endian') for index,name in enumerate(('entry','phoff','phentsize','phnum'))]
    body=original.split(b'\n',1)[1]
    retained=body.replace(b'fn elf64_load_segments(',b'fn elf64_metadata_admit(',1)
    assert raw.endswith(retained)
    assert raw.count(b'fn elf64_metadata_admit(')==1
    assert retained.replace(b'fn elf64_metadata_admit(',b'fn elf64_load_segments(',1)==body
    old=abi['retained_admission']
    assert old['source_sha256']==sha(original) and old['body_sha256']==sha(body)
    assert old['body_bytes']==len(body) and old['private_entry']=='elf64_metadata_admit'
    assert abi['phoff_is_file_offset'] and not abi['at_phdr_computed']
    return abi


def adapted_source(name, raw):
    """Change public definition/header only; retain every function body."""
    assert name in PROVIDERS
    if name in ('parser','load'):
        header,exports,original_body=raw.split(b'\n',2)
        public=b'f0' if name=='parser' else b'elf64_load_metadata'
        assert header+b'\n'==PROFILE and exports==b'exports('+public+b')'
        intermediate=PROFILE+b'exports(f0)\n'+original_body.replace(b'fn '+public+b'(',b'fn f0(',1)
    else:
        header,original_body=raw.split(b'\n',1)
        assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
        intermediate=elf_providers.adapt_core_source(raw)
    assert intermediate.startswith(PROFILE+b'exports(f0)\n')
    first=re.match(rb'fn ([A-Za-z_0-9]+)\(',original_body);assert first
    original_name=first.group(1)
    assert not re.search(rb'"function"\s*:\s*"'+original_name+rb'"',original_body)
    body=intermediate.split(b'\n',2)[2];assert body.startswith(b'fn f0(')
    public=EXPORTS[name].encode()
    transformed=body.replace(b'fn f0(',b'fn '+public+b'(',1)
    assert transformed.replace(b'fn '+public+b'(',b'fn '+original_name+b'(',1)==original_body
    return PROFILE+b'exports('+public+b')\n'+transformed


def build(output,args):
    """Use the same seven compiler arguments as the resident bridge builder."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    profile=getattr(args,'disk_init_resource_profile',resource_layout.LEGACY_PROFILE)
    sources={str(path):identity(path) for path in source_paths(profile)}
    report=dict(schema='heptakernel.ext2-vfs-disk-exec-native-build.v1',status='FAIL',
        output=str(output),runtime_qualified=False,full_linux_acceptance='HOLD',
        mixed_profile_prelink_claimed=False,exports=EXPORTS,
        elf_admission_returns_metadata=True,native_at_phdr_mapping=False,
        elf_placement_policy='caller over the same immutable admitted ELF',
        provider_adaptation='profile/export header and first public function name only')
    try:
        abi=load_abi()
        original=bridge.build(output/'bridge-baseline',args)
        assert original['resource_profile']['profile']==profile
        for path,row in original['source_inputs'].items():
            assert path not in sources or sources[path]==row
            sources[path]=row
        report.update(source_inputs=sources,metadata_abi=abi,metadata_abi_identity=identity(METADATA_ABI),
            baseline_bridge_report=identity(output/'bridge-baseline/report.json'),
            baseline_bridge_verifier=identity(Path(bridge.__file__).resolve()),
            legacy_elf_adapter=identity(Path(elf_providers.__file__).resolve()),
            compiler_identities=original['compiler_identities'],tools=original['tools'],
            toolchains=original['toolchains'],common_vfs=original['common_vfs'],
            resource_profile=original['resource_profile'],
            standalone=original['standalone'],ordinary=dict(original['ordinary']),
            bridge_abi=original['abi'],bridge_source_identity=original['bridge_source_identity'],
            ordinary_provider_adaptations={})
        compiler=Path(original['compiler_identities']['views']['path'])
        extra=output/'disk-elf-providers';extra.mkdir()
        paths=list(original['ordinary_graph']['object_paths']);hashes=list(original['ordinary_graph']['object_sha256'])
        assert len(paths)==len(hashes)==27
        for name,path in PROVIDERS.items():
            raw=path.read_bytes();source=adapted_source(name,raw)
            native=unified.strict.compile_twice(compiler,extra,name,source)
            original_body=raw.split(b'\n',2 if name in ('parser','load') else 1)[-1]
            native.update(original_source=str(path.relative_to(ROOT)),
                original_source_identity=identity(path),exported=EXPORTS[name],
                profile='hepta.hia.program.link-views.v1',original_body_sha256=sha(original_body),
                complete_body_preserved_except_public_definition=True,
                source_identity=identity(extra/(name+'.hepta')),
                compile_outputs=[identity(extra/(name+f'.compile-{i}.stdout')) for i in range(2)])
            report['ordinary_provider_adaptations'][name]=native
            report['ordinary']['disk_exec_'+name]=native
            paths.append(native['path']);hashes.append(native['object_sha256'])
        gate=output/'ordinary-admission';gate.mkdir()
        admission=unified.admit_and_link(Path(original['compiler_identities']['core']['path']),
            gate,list(map(Path,paths)),exported=EXPORTS['bridge'],expected_object_sha256=hashes)
        assert (admission['prelink']['objects'],admission['prelink']['records'],
                admission['prelink']['relocations'])==(32,67,40)
        assert admission['prelink']['object_capacity']==32
        report['ordinary_graph']=dict(object_paths=paths,object_sha256=hashes,**admission)
        report['ordinary_gate_files']={name:identity(gate/name)
            for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        report['ordinary_shared_library']=identity(admission['linked']['path'])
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
        report.update(status='COMPILED',ordinary_native_prelink_pass=True,every_original_source_reread=True)
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        write_json(output/'report.json',report)
    return report


def verify_build(built):
    """Recheck the original frozen bridge plus every new adapter and object."""
    for name in ('baseline_bridge_report','baseline_bridge_verifier','legacy_elf_adapter','metadata_abi_identity'):
        assert identity(built[name]['path'])==built[name]
    original=json.loads(Path(built['baseline_bridge_report']['path']).read_bytes())
    bridge.verify_build(original)
    # This generic verifier rereads current sources, tools, native objects and
    # the six privilege terminals without assuming an old graph object count.
    bridge.baseline.verify_build(built)
    assert built['exports']==EXPORTS and built['metadata_abi']==load_abi()
    assert built['standalone']==original['standalone'] and built['bridge_abi']==original['abi']
    assert built['resource_profile']==original['resource_profile']
    assert built['bridge_source_identity']==original['bridge_source_identity']
    graph=built['ordinary_graph']
    assert len(graph['object_paths'])==len(graph['object_sha256'])==32
    assert graph['object_paths'][:27]==original['ordinary_graph']['object_paths']
    assert graph['object_sha256'][:27]==original['ordinary_graph']['object_sha256']
    assert (graph['prelink']['objects'],graph['prelink']['records'],graph['prelink']['relocations'])==(32,67,40)
    assert graph['prelink']['object_capacity']==32 and graph['prelink']['code']==0
    assert graph['prelink']['admitted_object_sha256']==graph['object_sha256']
    assert set(built['ordinary_provider_adaptations'])==set(PROVIDERS)
    for index,(name,path) in enumerate(PROVIDERS.items(),27):
        row=built['ordinary_provider_adaptations'][name];source=adapted_source(name,path.read_bytes())
        assert identity(path)==row['original_source_identity']
        assert row['original_source']==str(path.relative_to(ROOT)) and row['exported']==EXPORTS[name]
        assert identity(row['source_identity']['path'])==row['source_identity']
        assert Path(row['source_identity']['path']).read_bytes()==source and row['source_sha256']==sha(source)
        assert row['compiler_sha256']==built['compiler_identities']['views']['sha256']
        assert row['original_body_sha256']==sha(path.read_bytes().split(b'\n',2 if name in ('parser','load') else 1)[-1])
        assert graph['object_paths'][index]==row['path'] and graph['object_sha256'][index]==row['object_sha256']
        raw=Path(row['path']).read_bytes()
        for receipt in row['compile_outputs']:
            assert identity(receipt['path'])==receipt and Path(receipt['path']).read_bytes()==raw
        parsed=object_elf(raw);text=parsed['sections']['.text']['data']
        assert sha(text)==row['text_sha256'] and len(text)==row['text_bytes']
        assert unified.strict.abi_records(Path(row['path']))==row['abi'] and len(row['abi'])==1
    for row in built['ordinary_gate_files'].values():
        assert identity(row['path'])==row
    for filename,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                           ('gate-workspace.bin','workspace_sha256')):
        assert built['ordinary_gate_files'][filename]['sha256']==graph['prelink'][field]
    shared=built['ordinary_shared_library']
    assert identity(shared['path'])==shared and shared['path']==graph['linked']['path']
    assert len(built['standalone'])==6 and len(built['object_paths'])==len(built['object_sha256'])==38
    # JSON key sorting may reorder the standalone dictionary. The frozen
    # baseline object lists retain the actual link order independently of it.
    standalone_paths=original['object_paths'][27:]
    standalone_hashes=original['object_sha256'][27:]
    assert len(standalone_paths)==len(set(standalone_paths))==len(standalone_hashes)==6
    assert {row['path']:row['object_sha256'] for row in built['standalone'].values()}==\
        dict(zip(standalone_paths,standalone_hashes,strict=True))
    assert built['object_paths']==graph['object_paths']+standalone_paths
    assert built['object_sha256']==graph['object_sha256']+standalone_hashes
    assert (built['ordinary_object_count'],built['standalone_object_count'],built['linked_object_count'])==(32,6,38)
    assert not built['mixed_profile_prelink_claimed'] and not built['native_at_phdr_mapping']


# Retain the frozen bridge's sealed-link and complete .text/rel32/PT_LOAD/
# ELF64-to-ELF32 verification bodies without semantic changes.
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
