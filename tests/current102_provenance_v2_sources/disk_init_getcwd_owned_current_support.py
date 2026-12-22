# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one owned-getcwd caller while retaining the original 101-object proof.

Build performs assembly/linking and static stack qualification. Saved readback
may run host objdump through the unchanged analyzers; neither mode runs a guest.
"""
from __future__ import annotations
import argparse
import fnmatch
import json
from pathlib import Path
import shutil
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned current runtime proof requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_disk_init_getcwd_owned_current as author
import check_disk_init_getcwd_owned_current_stack as syscall_stack
import check_disk_init_boot_stack as boot_stack
import disk_init_callback_dispatch_runtime_build_support as current
import disk_init_getcwd_owned_link_support as link
import disk_init_getcwd_owned_guest_support as guest
import build_disk_init_runtime as runtime
from hia_object_snapshot import ALL_SEALS, sealed_objects, verify_originals

require, identity, sha = link.require, link.identity, link.digest
same, read_receipt, write_json = link._same, link._read_receipt, link._write
SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-linked-image.v1'
EXPORT = link.candidate_owner.author.EXPORT
FALSE_CLAIMS = ('runtime_qualified', 'guest_qualified', 'default_runtime_integrated',
    'native_prelink_gate', 'unified_mixed_profile_gate_claimed', 'mixed_profile_prelink_claimed',
    'native_loaded', 'native_executed', 'ordinary_user_return_qualified')
ZERO_COUNTS = ('compiler_invocations', 'prelinker_invocations', 'native_loads',
               'native_calls', 'actual_privileged_calls', 'guest_executions')


def read_inputs(original_path, selection_path, *, _v2):
    original_path = Path(original_path).resolve(); raw = original_path.read_bytes()
    original = link.selection_owner._read_json(raw)
    require(original.get('schema') == current.SCHEMA and original.get('status') == 'COMPILED',
            'Expected the current callback-dispatch native report')
    _v2.qualify(original)
    selected, selected_receipt, selected_raw = link._read_selection(selection_path)
    for field, key in (('original', 'preserved_vm_runtime_report'),
                       ('ordinary', 'usercopy_providers_report'), ('transfer', 'usercopy_transfer_report')):
        same(selected['reports'][field], original[key], 'Current report ancestry differs: ' + field)
    paths, hashes = original['object_paths'], original['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 101, 'Expected 101 unique retained inputs')
    same(selected['object_paths'][:75], paths[:75], 'Original provider prefix differs')
    same(selected['object_sha256'][:75], hashes[:75], 'Original provider prefix bytes differ')
    require(selected['object_paths'][76] == paths[76] and selected['object_sha256'][76] == hashes[76],
            'Original transfer object differs')
    require(original['usercopy_frame']['native']['path'] == paths[75] and
            selected['object_paths'][75] not in paths, 'Retain the old caller and append the new caller')
    candidate = link.selection_owner._read_json(read_receipt(selected['reports']['candidate']))
    same(candidate['compiler'], original['compiler_identities']['user_views'], 'User-view compiler differs')
    same(candidate['compiler_qualification'], original['toolchains']['user_views'], 'Compiler qualification differs')
    path, digest = selected['object_paths'][75], selected['object_sha256'][75]
    require(candidate['compile']['object']['path'] == path and
            candidate['compile']['object']['sha256'] == digest, 'Selected candidate object differs')
    inventory = dict(object_paths=paths + [path], object_sha256=hashes + [digest])
    require(len(set(inventory['object_paths'])) == 102, 'New inventory has an input collision')
    for path, expected in zip(inventory['object_paths'], inventory['object_sha256'], strict=True):
        require(sha(Path(path).read_bytes()) == expected, 'Retained native input changed')
    require(original_path.read_bytes() == raw, 'Original report changed during readback')
    receipts = dict(original=link._receipt(original_path, raw), selection=selected_receipt)
    return original, selected, inventory, receipts, (raw, selected_raw)


def source_inputs(original, selected):
    result = {}
    for records in (original['source_inputs'], selected['source_inputs']):
        for receipt in records.values():
            path = Path(receipt['path']).resolve()
            require(path.is_relative_to(ROOT), 'Native source is outside the retained repository')
            same(identity(path), receipt, 'Current source identity differs')
            name = str(path.relative_to(ROOT))
            require(name not in result or result[name] == receipt, 'Source identity collision')
            result[name] = receipt
    for path in {Path(__file__).resolve(), Path(author.__file__).resolve(), author.BOOT, author.LINKER,
                 author.STACK, Path(link.__file__).resolve(), Path(guest.__file__).resolve(),
                 Path(runtime.__file__).resolve()}:
        name = str(path.relative_to(ROOT)); receipt = identity(path)
        require(name not in result or result[name] == receipt, 'New source identity collision')
        result[name] = receipt
    return dict(sorted(result.items()))


def tools_for(original):
    result = link._tools(original); name = shutil.which('as')
    require(name is not None, 'Assembler is required')
    result['as'] = identity(Path(name).resolve())
    if 'as' in original['tools']:
        same(result['as'], original['tools']['as'], 'Original assembler differs')
    return result


def candidate_text_binding(inventory, final):
    path, expected = inventory['object_paths'][-1], inventory['object_sha256'][-1]
    raw = Path(path).read_bytes(); require(sha(raw) == expected, 'Candidate object changed')
    contract = link.user_contract.inspect_object(raw, imports=link.candidate_owner.IMPORTS,
                                                 exports=link.candidate_owner.EXPORTS)
    original = current.object_elf(raw); text = original['sections']['.text']
    exports = {name: row for name, row in original['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    require(set(exports) == {EXPORT}, 'Candidate export inventory differs')
    loaded = final['sections']['.text']; destination = final['symbols'][EXPORT]
    require(loaded['type'] == 1 and loaded['flags'] & 7 == 6 and
            destination['section'] == loaded['index'] and
            all(destination[key] == exports[EXPORT][key] for key in ('info', 'other', 'size')) and
            loaded['address'] <= destination['value'] < destination['value'] + destination['size'] <=
            loaded['address'] + loaded['size'], 'Candidate export is not fully in executable text')
    base = destination['value'] - exports[EXPORT]['value']
    wanted = bytearray(text['data']); relocations = []; touched = set()
    relocation = original['sections']['.rela.text']
    require(relocation['stride'] == 24 and relocation['size'] == 37 * 24,
            'Expected exactly 37 candidate relocations')
    require(all(not row['size'] or name == '.rela.text' for name, row in original['sections'].items()
                if row['type'] in (4, 9)), 'Unexpected candidate relocation section')
    names = set()
    for at in range(0, relocation['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
        require(info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted) and
                wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4),
                'Candidate relocation is not an unresolved rel32 call')
        operands = set(range(offset, offset + 4)); require(not touched & operands, 'Relocations overlap')
        touched |= operands
        name = original['records'][info >> 32]['name']; names.add(name)
        require(name in link.candidate_owner.IMPORTS, 'Candidate import differs')
        symbol = final['symbols'][name]
        require(symbol['section'] == loaded['index'] and symbol['info'] == 18 and symbol['other'] == 0,
                'Candidate provider is not a bound executable export')
        displacement = symbol['value'] + addend - base - offset
        require(-(1 << 31) <= displacement < 1 << 31, 'Candidate rel32 displacement overflows')
        struct.pack_into('<i', wanted, offset, displacement)
        relocations.append(dict(offset=offset, target=name, address=symbol['value'], displacement=displacement))
    require(names == set(link.candidate_owner.IMPORTS) and len(names) == 19, 'Candidate import inventory differs')
    require(current.disk.block.section_bytes_at(final, base, len(wanted)) == wanted,
            'Complete linked candidate text differs')
    return dict(path=path, object_sha256=expected, text_base=base, text_bytes=len(wanted),
                original_text_sha256=sha(text['data']), loaded_text_sha256=sha(wanted),
                exports={EXPORT: destination['value']}, relocations=relocations, contract=contract)


def metadata_binding(inventory, final):
    expected = {}
    for index, (path, digest) in enumerate(zip(inventory['object_paths'], inventory['object_sha256'], strict=True)):
        raw = Path(path).read_bytes(); require(sha(raw) == digest, 'Metadata source changed')
        parsed = current.object_elf(raw)
        if index == 101:
            require({name for name in parsed['sections'] if name.startswith('.hia.')} == {'.hia.uabi'},
                    'Appended caller contains unexpected metadata')
        for name, section in parsed['sections'].items():
            if not name.startswith('.hia.'):
                continue
            output_name = author.OWNED_SECTION if index == 101 else name
            alignment = section['alignment']
            require(section['type'] == 1 and section['flags'] == 0 and type(alignment) is int and
                    alignment > 0 and alignment & (alignment - 1) == 0, 'Metadata geometry differs')
            row = expected.setdefault(output_name, dict(data=bytearray(), alignment=1, inputs=[]))
            row['data'].extend(bytes((-len(row['data'])) % alignment))
            row['inputs'].append(dict(path=path, index=index, source_section=name, offset=len(row['data']),
                                      bytes=section['size'], sha256=sha(section['data']), alignment=alignment))
            row['data'].extend(section['data']); row['alignment'] = max(row['alignment'], alignment)
    require(set(expected) == {name for name in final['sections'] if name.startswith('.hia.')},
            'Final metadata section inventory differs')
    result = {}
    for name, row in expected.items():
        section = final['sections'][name]
        require(section['type'] == 1 and section['flags'] == 0 and section['address'] == 0 and
                section['alignment'] == row['alignment'] and section['data'] == row['data'] and
                section['size'] == len(row['data']), 'Complete final metadata differs: ' + name)
        result[name] = dict(bytes=len(row['data']), sha256=sha(row['data']), alignment=row['alignment'], inputs=row['inputs'])
    require(len(result[author.OWNED_SECTION]['inputs']) == 1 and
            result[author.OWNED_SECTION]['inputs'][0]['index'] == 101, 'New metadata lost its exclusive owner')
    require(len(result['.hia.uabi']['inputs']) == 1 and result['.hia.uabi']['inputs'][0]['index'] == 75,
            'Original User-view metadata lost its exclusive owner')
    return result


def native_ranges(rows, final, inventory):
    require(len(rows) == 102 and [row['path'] for row in rows] == inventory['object_paths'],
            'Complete native row inventory differs')
    text = final['sections']['.text']; require(text['flags'] & 7 == 6 and text['type'] == 1, 'Invalid text section')
    spans = []
    for row in rows:
        start, size = row['text_base'], row['text_bytes']
        require(type(start) is int and type(size) is int and size > 0 and
                text['address'] <= start < start + size <= text['address'] + text['size'],
                'Native object is outside executable text')
        spans.append(dict(path=row['path'], start=start, end=start + size))
    require(all(a['end'] <= b['start'] for a, b in zip(spans, spans[1:])),
            'Native object order changed or whole text intervals overlap')
    return spans


def linked_binding(original, selected, inventory, linked, image, *, _v2):
    # Execute the unchanged 101-object owner against BOTH actual new images.
    previous = _v2.bind_top(original, linked, image)
    images = []; additions = []; metadata = []; intervals = []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = current.image_elf(Path(path).read_bytes())
        require(len(retained['native']) == 101 and final['bits'] == retained['bits'], 'Original proof scope differs')
        added = candidate_text_binding(inventory, final); additions.append(added)
        rows = retained['native'] + [{key: value for key, value in added.items() if key != 'contract'}]
        intervals.append(native_ranges(rows, final, inventory))
        metadata.append(metadata_binding(inventory, final))
        images.append(dict(retained, native=rows))
    same(additions[0], additions[1], 'Candidate ELF32 binding differs')
    same(metadata[0], metadata[1], 'ELF32 metadata differs')
    same(intervals[0], intervals[1], 'ELF32 text ranges differ')
    require(previous['bootcall_aggregate']['object_inventory_count'] == 101 and
            previous['timercall_aggregate']['object_inventory_count'] == 99, 'Preserved profile scopes differ')
    return dict(images=images, preserved_101_binding=previous, total_native_object_count=102,
        candidate_text=additions[0], complete_metadata=metadata[0], complete_text_intervals=intervals[0],
        retained_object_count=101, appended_object_count=1, original_101_linked_binding_reexecuted=True,
        retained_native_text_order_unchanged=True, original_user_view_metadata_exclusive=True,
        separate_owned_metadata_section=author.OWNED_SECTION,
        bootcall_inventory_scope='unchanged-101-object-prefix', timercall_inventory_scope='unchanged-99-object-prefix',
        candidate_imports=19, candidate_rel32_calls=37, unified_mixed_profile_gate_claimed=False,
        runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD')


def descriptor_binding(sealing, inventory, script):
    descriptors = sealing['native_descriptors']; host = sealing['host_descriptors']
    require(len(descriptors) == 102 and len(host) == 2 and len(set(descriptors + host)) == 104 and
            all(type(fd) is int and fd >= 0 for fd in descriptors + host), 'Sealed FD inventory differs')
    for key in ('native_seals', 'observer_seals', 'linker_seals'):
        link.selection_owner._integer(sealing[key], ALL_SEALS, key)
    same(sealing['object_sha256'], inventory['object_sha256'], 'Sealed native bytes differ')
    candidate_fd = descriptors[-1]
    require(sealing['candidate_descriptor'] == candidate_fd, 'Candidate FD differs from appended native input')
    pattern = author.descriptor_pattern(candidate_fd)
    require(sealing['candidate_selector'] == pattern and script == author.linker_bytes(candidate_fd),
            'Exact linker selector derivation differs')
    all_paths = ['/proc/self/fd/' + str(fd) for fd in host + descriptors]
    matches = [name for name in all_paths if fnmatch.fnmatchcase(name, pattern)]
    require(matches == ['/proc/self/fd/' + str(candidate_fd)], 'Metadata selector does not match exactly one input')
    return dict(candidate_descriptor=candidate_fd, selector=pattern, unique_match=matches[0],
                source_native_object=inventory['object_paths'][-1], sealed_native_objects=102,
                original_input_order_preserved=True, actual_linker_script_bound=True)


def normal_return_binding(images, symbols):
    base = symbols['callback_finish_restore_frame_site']
    require(base == symbols['callback_dispatch_guard_return'], 'Normal return does not follow dispatch guard')
    wanted = b'\x48\x8b\x05' + struct.pack('<i', symbols['captured_frame'] - base - 7)
    wanted += bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    require(symbols['callback_finish_restore_return'] == base + 7 and
            symbols['callback_finish_return_end'] == symbols['process_exit'] == base + len(wanted),
            'Original normal-return boundary differs')
    for image in images:
        require(current.disk.block.section_bytes_at(image, base, len(wanted)) == wanted,
                'Captured-frame restoration or saved-register return differs')
    return dict(address=base, bytes=len(wanted), sha256=sha(wanted), raw_frame_restored_to_rax=True,
                all_six_saved_registers_restored=True, alignment_debt_released=True,
                native_user_return_executions=0, ordinary_user_return_qualified=False)


def observer_bytes_binding(report):
    """Bind all allocated observer bytes, including every resolved relocation."""
    original=link.original_owner.object_elf(link._read_receipt(report['observer']))
    allocated={row['index']:row for row in original['sections'].values() if row['flags']&2 and row['size']}
    observations=[]
    for key in ('linked','image'):
        raw=link._read_receipt(report[key]);final=current.image_elf(raw);bases={};destinations={}
        for index,section in allocated.items():
            anchors={name:row for name,row in original['symbols'].items() if row['section']==index}
            assert all(name in final['symbols'] for name in anchors)
            if anchors:
                placements={final['symbols'][name]['value']-row['value'] for name,row in anchors.items()}
                assert len(placements)==1,('observer section anchors disagree',section['name'])
                base=placements.pop()
            else:
                assert section['name']=='.multiboot' and section['size']==12
                header=final['sections']['.multiboot']
                assert header['address']==0x100000 and header['size']==section['size']
                base=header['address']
            bases[index]=base
            owners=[s for s in final['sections'].values() if s['flags']&2 and s['address']<=base and base+section['size']<=s['address']+s['size']]
            assert len(owners)==1 and owners[0]['flags']==section['flags'] and owners[0]['type']==section['type']
            assert all(final['symbols'][name]['section']==owners[0]['index'] for name in anchors)
            assert base%max(1,section['alignment'])==0
            destinations[index]=owners[0]
        spans=sorted((bases[i],bases[i]+s['size']) for i,s in allocated.items())
        assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
        expected={i:bytearray(s['data'] if s['type']!=8 else bytes(s['size'])) for i,s in allocated.items()}
        changed={i:set() for i in allocated};relocations=[]
        for section in original['sections'].values():
            if section['type']!=4:continue
            index=section['info'];assert index in allocated
            assert section['stride']==24 and section['size']%24==0
            for at in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                symbol=original['records'][info>>32];kind=info&0xffffffff
                if symbol['section']==0:
                    assert symbol['name'] in final['symbols']
                    value=final['symbols'][symbol['name']]['value']
                elif symbol['section']==0xfff1:value=symbol['value']
                else:
                    assert symbol['section'] in bases
                    value=bases[symbol['section']]+symbol['value']
                if kind==1:width,fmt,wanted=8,'<Q',value+addend
                elif kind in (2,4):width,fmt,wanted=4,'<i',value+addend-bases[index]-offset
                elif kind==10:width,fmt,wanted=4,'<I',value+addend
                elif kind==11:width,fmt,wanted=4,'<i',value+addend
                else:raise AssertionError(('unmodeled observer relocation',kind))
                assert 0<=offset and offset+width<=len(expected[index])
                touched=set(range(offset,offset+width));assert not changed[index]&touched;changed[index]|=touched
                expected[index][offset:offset+width]=struct.pack(fmt,wanted)
                relocations.append(dict(section=allocated[index]['name'],offset=offset,kind=kind,target=symbol['name'],value=wanted))
        sections=[]
        for index,wanted in expected.items():
            base=bases[index];section=allocated[index]
            loads=[s for s in final['segments'] if s['type']==1 and s['physical']<=base and base+len(wanted)<=s['physical']+s['memory_bytes']]
            assert len(loads)==1;load=loads[0]
            assert load['address']==load['physical'] and load['flags']==(6 if section['flags']&1 else 5)
            payload=raw[load['offset']:load['offset']+load['file_bytes']]+bytes(load['memory_bytes']-load['file_bytes'])
            offset=base-load['physical'];assert payload[offset:offset+len(wanted)]==wanted,('complete observer section',section['name'])
            sections.append(dict(name=section['name'],address=base,bytes=len(wanted),sha256=sha(wanted),flags=section['flags'],type=section['type']))
        observations.append(dict(bits=final['bits'],sections=sections,relocations=relocations))
    assert observations[0]['sections']==observations[1]['sections']
    assert observations[0]['relocations']==observations[1]['relocations']
    return dict(images=observations,complete_allocated_observer_bytes_bound=True,
        complete_observer_relocations_bound=True,observer_source=author.check(),guest_executions=0)


def static_proofs(report):
    images = [current.image_elf(read_receipt(report[key])) for key in ('linked', 'image')]
    symbols = guest.image_symbols(images)
    physical = runtime.physical_binding(report['linked']['path'])
    same(physical['symbols'], symbols, 'Current physical-symbol binding differs')
    executable = {key: report[key] for key in ('linked', 'image', 'executable_binding')}
    return dict(physical_binding=physical, observer_binding=observer_bytes_binding(report),
        normal_return_binding=normal_return_binding(images, symbols),
        boot_stack=boot_stack.prove(executable, symbols),
        syscall_stack=syscall_stack.prove(executable, physical, callback_kind='native-dispatch'),
        static_only=True, native_guest_executions=0, irq_or_fault_stack_requalified=False)


def build(output, original_report, selection_report):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), commands=[], full_linux_acceptance='HOLD',
                  **dict.fromkeys(FALSE_CLAIMS, False), **dict.fromkeys(ZERO_COUNTS, 0))
    try:
        source = author.check()
        original, selected, inventory, receipts, raw_reports = read_inputs(original_report, selection_report)
        sources = source_inputs(original, selected); tools = tools_for(original)
        report.update(inputs=receipts, inventory=inventory, source_binding=source, source_inputs=sources,
                      tools=tools, validator=identity(__file__))
        inputs = output / 'inputs'; inputs.mkdir()
        contents = {'original-native.json': raw_reports[0], 'selection.json': raw_reports[1],
                    'observer.S': author.BOOT.read_bytes(), 'linker-template.ld.in': author.LINKER.read_bytes()}
        snapshots = {}
        for name, content in contents.items():
            path = inputs / name; path.write_bytes(content); snapshots[name] = identity(path)
        report['input_snapshots'] = snapshots
        for name, receipt in sources.items():
            target = inputs / 'source' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read_receipt(receipt))
        observer = output / 'observer.o'
        with sealed_objects([inputs / 'observer.S'], [snapshots['observer.S']['sha256']]) as assembly:
            link._run(output, 'assemble', [tools['as']['path'], '--64', '-o', observer, assembly['paths'][0]],
                      report['commands'], pass_fds=assembly['descriptors'])
            verify_originals([inputs / 'observer.S'], assembly['payloads'])
            report['assembly_sealing'] = dict(descriptors=list(assembly['descriptors']), seals=assembly['seals'],
                                               source_sha256=snapshots['observer.S']['sha256'])
        report['observer'] = identity(observer)
        report['observer_providers'] = link.observer_provider_bindings(inventory, observer.read_bytes())
        require(len(link._observer_calls(observer.read_bytes())) == 1, 'Expected exactly one owned bridge call')
        linked, image, script = output / 'guest.elf', output / 'guest32.elf', output / 'resolved-linker.ld'
        with sealed_objects(inventory['object_paths'], inventory['object_sha256']) as native:
            candidate_fd = native['descriptors'][-1]
            script.write_bytes(author.linker_bytes(candidate_fd)); report['linker'] = identity(script)
            with sealed_objects([observer, script], [report['observer']['sha256'], report['linker']['sha256']]) as host:
                sealing = dict(native_descriptors=list(native['descriptors']), host_descriptors=list(host['descriptors']),
                    candidate_descriptor=candidate_fd, candidate_selector=author.descriptor_pattern(candidate_fd),
                    native_seals=native['seals'], observer_seals=host['seals'], linker_seals=host['seals'],
                    object_sha256=native['sha256'])
                report['sealed_inputs'] = sealing
                report['descriptor_binding'] = descriptor_binding(sealing, inventory, script.read_bytes())
                link._run(output, 'link', [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z',
                    'max-page-size=0x1000', '-T', host['paths'][1], '-o', linked, host['paths'][0], *native['paths']],
                    report['commands'], pass_fds=native['descriptors'] + host['descriptors'])
                verify_originals([observer, script], host['payloads'])
            verify_originals(inventory['object_paths'], native['payloads'])
        require(not link._run(output, 'undefined', [tools['nm']['path'], '-u', linked], report['commands']).strip(),
                'Linked image has undefined imports')
        link._run(output, 'convert', [tools['objcopy']['path'], '-O', 'elf32-i386', linked, image], report['commands'])
        report.update(linked=identity(linked), image=identity(image),
            executable_binding=linked_binding(original, selected, inventory, linked, image),
            observer_linked_calls=link.observer_linked_calls(observer.read_bytes(), linked, image))
        # Later proof stages reread the pinned reports through the complete gate.
        del original, selected, raw_reports, contents
        report['static_proofs'] = static_proofs(report)
        report.update(status='LINKED', preserved_object_count=101, appended_object_count=1, linked_object_count=102,
            candidate_import_count=19, candidate_external_call_sites=37, complete_input_bytes_reread=True,
            current_callback_stack_statically_bound=True, native_linked=True, original_101_linked_binding_retained=True)
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'link-report.json', report)
    return report


def verify(report, *, _v2):
    require(report.get('schema') == SCHEMA and report.get('status') == 'LINKED', 'Expected a current linked-image report')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported qualification claim: ' + name)
    for name, expected in {**dict.fromkeys(ZERO_COUNTS, 0), 'preserved_object_count': 101,
            'appended_object_count': 1, 'linked_object_count': 102, 'candidate_import_count': 19,
            'candidate_external_call_sites': 37}.items():
        link.selection_owner._integer(report.get(name), expected, name)
    for name in ('complete_input_bytes_reread', 'current_callback_stack_statically_bound',
                 'native_linked', 'original_101_linked_binding_retained'):
        require(report.get(name) is True, 'Missing static proof: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Full Linux acceptance differs')
    same(identity(__file__), report['validator'], 'Current image validator changed')
    same(author.check(), report['source_binding'], 'Derived observer/checker source changed')
    original, selected, inventory, receipts, raw_reports = _v2.read_inputs(
        report['inputs']['original']['path'], report['inputs']['selection']['path'])
    same(receipts, report['inputs'], 'Input report identities differ')
    same(inventory, report['inventory'], '102-object inventory differs')
    sources = source_inputs(original, selected); same(sources, report['source_inputs'], 'Source manifest differs')
    tools = tools_for(original); same(tools, report['tools'], 'Native tools differ')
    output = Path(report['output']).resolve(); require(str(output) == report['output'], 'Output is not canonical')
    inputs = output / 'inputs'
    expected = {'original-native.json': raw_reports[0], 'selection.json': raw_reports[1],
                'observer.S': author.BOOT.read_bytes(), 'linker-template.ld.in': author.LINKER.read_bytes()}
    require(set(report['input_snapshots']) == set(expected), 'Input snapshot inventory differs')
    for name, content in expected.items():
        row = report['input_snapshots'][name]
        require(row['path'] == str(inputs / name) and read_receipt(row) == content, 'Input snapshot differs: ' + name)
    # Both names retain the same raw report bytes after the snapshot comparison.
    del expected, raw_reports
    captured = inputs / 'source'
    require({str(p.relative_to(captured)) for p in captured.rglob('*') if p.is_file()} == set(sources),
            'Source snapshot file inventory differs')
    for name, receipt in sources.items():
        require(not (captured / name).is_symlink() and (captured / name).read_bytes() == read_receipt(receipt),
                'Complete source snapshot differs: ' + name)
    assembly = report['assembly_sealing']; afd = assembly['descriptors']
    require(len(afd) == 1 and type(afd[0]) is int and afd[0] >= 0, 'Assembler FD inventory differs')
    link.selection_owner._integer(assembly['seals'], ALL_SEALS, 'assembler seals')
    require(assembly['source_sha256'] == report['input_snapshots']['observer.S']['sha256'],
            'Assembled sealed source differs')
    paths = dict(observer=output / 'observer.o', linker=output / 'resolved-linker.ld',
                 linked=output / 'guest.elf', image=output / 'guest32.elf')
    for key, path in paths.items():
        require(report[key]['path'] == str(path), 'Output artifact path differs: ' + key)
        read_receipt(report[key])
    raw_observer = read_receipt(report['observer'])
    require(len(link._observer_calls(raw_observer)) == 1, 'Observer has an unexpected bridge-call inventory')
    same(link.observer_provider_bindings(inventory, raw_observer), report['observer_providers'],
         'Observer provider closure differs')
    sealing = report['sealed_inputs']; native, host = sealing['native_descriptors'], sealing['host_descriptors']
    same(descriptor_binding(sealing, inventory, read_receipt(report['linker'])), report['descriptor_binding'],
         'Actual metadata selector differs')
    commands = report['commands']
    same(json.loads((output / 'commands.json').read_bytes(), object_pairs_hook=link.selection_owner._pairs,
                    parse_constant=link.selection_owner._invalid_constant), commands,
         'Original command journal differs')
    expected_commands = [
        [tools['as']['path'], '--64', '-o', str(paths['observer']), '/proc/self/fd/' + str(afd[0])],
        [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
         '-T', '/proc/self/fd/' + str(host[1]), '-o', str(paths['linked']), '/proc/self/fd/' + str(host[0]),
         *['/proc/self/fd/' + str(fd) for fd in native]],
        [tools['nm']['path'], '-u', str(paths['linked'])],
        [tools['objcopy']['path'], '-O', 'elf32-i386', str(paths['linked']), str(paths['image'])]]
    require(len(commands) == 4, 'Assembler/linker command count differs')
    inherited = [afd, native + host, [], []]
    for index, (row, label, command) in enumerate(zip(commands,
            ('assemble', 'link', 'undefined', 'convert'), expected_commands, strict=True)):
        same(row['command'], command, 'Tool arguments differ')
        same(row['inherited_descriptors'], inherited[index], 'Inherited descriptor list differs')
        require(row['label'] == label and row['cwd'] == str(output) and row['environment'] == {'PATH': ''} and
                row['timed_out'] is False, 'Tool context differs')
        link.selection_owner._integer(row['exit_code'], 0, 'tool exit code')
        link.selection_owner._integer(row['timeout_seconds'], 90, 'tool timeout')
        for stream in ('stdout', 'stderr'):
            require(row[stream]['path'] == str(output / (label + '.' + stream)), 'Tool stream path differs')
            content = read_receipt(row[stream])
            if label == 'undefined' and stream == 'stdout':
                require(not content.strip(), 'Image retains an unresolved import')
    observed = _v2.linked_binding(original, selected, inventory, paths['linked'], paths['image'])
    same(observed, report['executable_binding'], 'Complete original-plus-added image proof differs')
    same(link.observer_linked_calls(raw_observer, paths['linked'], paths['image']), report['observer_linked_calls'],
         'Actual observer call targets differ')
    # All uses of these decoded reports and the computed binding have completed.
    del original, selected, observed
    same(static_proofs(report), report['static_proofs'], 'Current callback/physical/stack proof differs')
    for receipt in sources.values():
        read_receipt(receipt)
    for receipt in tools.values():
        read_receipt(receipt)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-report', type=Path)
    parser.add_argument('--selection-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args(argv)
    if args.verify_report:
        if any((args.original_report, args.selection_report, args.output)):
            parser.error('--verify-report cannot be combined with build inputs')
        raw = args.verify_report.read_bytes()
        report = link.selection_owner._read_json(raw); verify(report)
        require(args.verify_report.read_bytes() == raw, 'Saved report changed during readback')
        result = dict(schema=SCHEMA, status='READBACK_PASS', report=link._receipt(args.verify_report, raw),
            fresh_compiler_invocations=0, fresh_assembler_invocations=0, fresh_linker_invocations=0,
            fresh_guest_executions=0, host_objdump_decoders_reexecuted=True,
            saved_native_objects=102, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    else:
        if not all((args.original_report, args.selection_report, args.output)):
            parser.error('build requires --original-report, --selection-report and --output')
        result = build(args.output, args.original_report, args.selection_report)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
