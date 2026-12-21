#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link retained owned-getcwd inputs and reread both images without execution.

The original 64-object proof remains authoritative. This separate consumer adds
the exact 37-call User-view candidate; it never substitutes the older 35-call
runtime verifier or claims a native mixed-profile admission gate.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getcwd image binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_getcwd_owned_selection_support as selection_owner
import userviews_contract as user_contract
from hia_object_snapshot import ALL_SEALS, sealed_objects, verify_originals


provider_binding = selection_owner.provider_binding
candidate_owner = provider_binding.candidate_owner
original_owner = selection_owner.original_owner
require = provider_binding.require
digest = provider_binding.digest
identity = provider_binding.identity
SCHEMA = 'heptakernel.disk-init-getcwd-owned-linked-image.v1'
COUNTS = dict(preserved_object_count=64, added_object_count=13, linked_object_count=77,
              candidate_import_count=19, candidate_external_call_sites=37,
              added_external_relocations=46)
FALSE_CLAIMS = ('runtime_qualified', 'guest_qualified', 'native_prelink_gate',
    'unified_mixed_profile_gate_claimed', 'mixed_profile_prelink_claimed',
    'default_runtime_integrated', 'physical_ownership_proved',
    'full_runtime_closure_verified', 'native_loaded', 'native_executed')
ZERO_COUNTS = ('compiler_invocations', 'prelinker_invocations', 'native_loads',
    'native_calls', 'actual_privileged_calls', 'guest_executions')
TRUE_CLAIMS = ('native_linked', 'linked_image_verified',
    'rel32_displacement_ranges_verified', 'complete_object_bytes_bound',
    'original_64_native_objects_unchanged', 'original_vm_frame_retained')


def _same(left, right, message):
    selection_owner._same(left, right, message)


def _write(path, value):
    candidate_owner.write_json(path, value)


def _receipt(path, content):
    return dict(path=str(Path(path).resolve()), bytes=len(content), sha256=digest(content))


def _read_receipt(receipt):
    path = Path(receipt['path'])
    require(path.is_absolute() and str(path.resolve()) == receipt['path'], 'Input path is not canonical')
    content = path.read_bytes()
    _same(_receipt(path, content), receipt, 'Recorded input bytes differ: ' + str(path))
    return content


def _read_selection(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    selected = selection_owner._read_json(raw)
    selection_owner.verify(selected)
    require(path.read_bytes() == raw, 'Selection report changed during verification')
    return selected, _receipt(path, raw), raw


def _original(selected):
    return selection_owner._read_json(_read_receipt(selected['reports']['original']))


def _tools(original):
    result = {name: original['tools'][name] for name in ('ld', 'nm', 'objcopy')}
    for receipt in result.values():
        _read_receipt(receipt)
    return result


def _observer_calls(raw):
    """Require a real direct relocation to the new caller in the supplied observer."""
    parsed = original_owner.object_elf(raw)
    require(struct.unpack_from('<HHI', raw, 16) == (1, 62, 1), 'Observer must be an x86-64 relocatable object')
    symbol = parsed['symbols'][candidate_owner.author.EXPORT]
    require(symbol['section'] == symbol['value'] == symbol['size'] == 0,
            'Observer must import the owned getcwd caller')
    indexed = {row['index']: row for row in parsed['sections'].values()}
    calls = []
    for name, relocation in parsed['sections'].items():
        if relocation['type'] != 4:
            continue
        require(relocation['stride'] == 24 and relocation['size'] % 24 == 0,
                'Observer relocation table differs')
        section = indexed[relocation['info']]
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            target = parsed['records'][info >> 32]['name']
            if target != candidate_owner.author.EXPORT:
                continue
            require(info & 0xffffffff == 4 and addend == -4 and section['flags'] & 4,
                    'Observer caller reference is not an executable rel32 call')
            require(1 <= offset and offset + 4 <= len(section['data']) and
                    section['data'][offset - 1] == 0xe8 and section['data'][offset:offset + 4] == bytes(4),
                    'Observer caller operand differs')
            calls.append(dict(section=section['name'], relocation_section=name,
                              offset=offset, target=target, addend=addend))
    require(calls and len({(row['section'], row['offset']) for row in calls}) == len(calls),
            'Observer has no unique direct owned getcwd call')
    return calls


def observer_linked_calls(raw, linked, image):
    """Bind the final direct call sites, without claiming observer semantics."""
    original = original_owner.object_elf(raw)
    calls = _observer_calls(raw)
    observations = []
    for path in (linked, image):
        final = original_owner.image_elf(Path(path).read_bytes())
        text = final['sections']['.text']
        require(text['type'] == 1 and text['flags'] & 7 == 6,
                'Observer call must be in executable nonwritable text')
        target = final['symbols'][candidate_owner.author.EXPORT]
        require(target['section'] == text['index'] and target['info'] == 18,
                'Final observer target is not the owned text function')
        rows = []
        for call in calls:
            source_section = original['sections'][call['section']]
            anchors = {name: row for name, row in original['symbols'].items()
                       if row['section'] == source_section['index'] and name in final['symbols']}
            require(anchors, 'Observer call section has no retained placement anchor')
            require(all(final['symbols'][name]['section'] == text['index'] for name in anchors),
                    'Observer placement anchor is not in final text')
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in anchors.items()}
            require(len(bases) == 1, 'Observer placement anchors disagree')
            base = bases.pop()
            address = base + call['offset']
            require(text['address'] <= address - 1 < address + 4 <= text['address'] + text['size'],
                    'Observer direct call is outside final executable text')
            displacement = target['value'] - address - 4
            require(-(1 << 31) <= displacement < 1 << 31, 'Observer direct call is out of rel32 range')
            expected = b'\xe8' + struct.pack('<i', displacement)
            require(original_owner.disk.block.section_bytes_at(final, address - 1, 5) == expected,
                    'Final observer call does not target the owned getcwd caller')
            rows.append(dict(**call, section_base=base, call_address=address - 1,
                target_address=target['value'], displacement=displacement, bytes_hex=expected.hex()))
        observations.append(dict(bits=final['bits'], calls=rows))
    require([row['bits'] for row in observations] == [64, 32], 'Observer image classes differ')
    _same(observations[0]['calls'], observations[1]['calls'], 'ELF32 observer calls differ')
    return dict(images=observations, direct_call_sites_bound=True,
                complete_observer_semantics_qualified=False, guest_executions=0)


def observer_provider_bindings(selected, raw):
    parsed = original_owner.object_elf(raw)
    providers = {}
    for path, expected in zip(selected['object_paths'], selected['object_sha256'], strict=True):
        content = Path(path).read_bytes()
        require(digest(content) == expected, 'Observer provider object changed')
        for name in selection_owner.runtime_owner._object_exports(content):
            require(name not in providers, 'Observer provider export collision')
            providers[name] = dict(path=path, object_sha256=expected)
    imported = {name for name, row in parsed['symbols'].items() if row['section'] == 0}
    defined = {name for name, row in parsed['symbols'].items() if row['section'] != 0}
    require(not defined & set(providers), 'Observer defines a retained native export')
    require(imported - set(providers) <= {'__kernel_start', '__kernel_end'},
            'Observer import is absent from the 77-object graph')
    require(candidate_owner.author.EXPORT in imported, 'Observer does not import the owned caller')
    return dict(native=[dict(name=name, **providers[name]) for name in sorted(imported & set(providers))],
                linker_symbols=sorted(imported - set(providers)),
                every_native_import_selected=True)


def _added_text_binding(selected, final):
    """Bind every byte of 13 additions and all 46 permitted call displacements."""
    rows = []
    final_text = final['sections']['.text']
    require(final_text['type'] == 1 and final_text['flags'] & 7 == 6,
            'Final native text must be allocated, executable and nonwritable')
    for path, expected in zip(selected['new_object_paths'], selected['new_object_sha256'], strict=True):
        raw = Path(path).read_bytes()
        require(digest(raw) == expected, 'Added object identity differs')
        original = original_owner.object_elf(raw)
        text = original['sections']['.text']
        exports = {name: row for name, row in original['symbols'].items()
                   if row['info'] == 18 and row['section'] == text['index']}
        require(exports, 'Added object has no text export')
        for name, row in exports.items():
            destination = final['symbols'][name]
            require(destination['info'] == row['info'] and destination['other'] == row['other'] and
                    destination['size'] == row['size'] and destination['section'] == final_text['index'] and
                    final_text['address'] <= destination['value'] <
                    destination['value'] + destination['size'] <= final_text['address'] + final_text['size'],
                    'Linked export identity differs: ' + name)
        bases = {final['symbols'][name]['value'] - row['value'] for name, row in exports.items()}
        require(len(bases) == 1, 'Added text exports disagree about their base')
        address = bases.pop()
        wanted, relocations = bytearray(text['data']), []
        relocation = original['sections'].get('.rela.text', dict(size=0, data=b''))
        require(relocation['size'] == len(relocation['data']) and relocation['size'] % 24 == 0,
                'Added relocation extent differs')
        require(all(not row['size'] or name == '.rela.text'
                    for name, row in original['sections'].items() if row['type'] in (4, 9)),
                'Added object has an unsupported relocation section')
        seen = set()
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            require(info & 0xffffffff == 4 and addend == -4, 'Added relocation kind differs')
            require(1 <= offset and offset + 4 <= len(wanted) and offset not in seen and
                    wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4),
                    'Added relocation operand differs')
            seen.add(offset)
            target_name = original['records'][info >> 32]['name']
            target_symbol = final['symbols'][target_name]
            require(target_symbol['section'] != 0, 'Added import remains undefined')
            target = target_symbol['value']
            displacement = target + addend - address - offset
            require(-(1 << 31) <= displacement < 1 << 31, 'Added rel32 displacement is out of range')
            struct.pack_into('<i', wanted, offset, displacement)
            relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
        require(original_owner.disk.block.section_bytes_at(final, address, len(wanted)) == wanted,
                'Linked added text differs from the retained object')
        rows.append(dict(path=path, object_sha256=expected, text_base=address, text_bytes=len(wanted),
            original_text_sha256=digest(text['data']), loaded_text_sha256=digest(wanted),
            exports={name: final['symbols'][name]['value'] for name in exports}, relocations=relocations))
    require(len(rows) == 13 and sum(len(row['relocations']) for row in rows) == 46,
            'Expected 13 additions and 46 external relocations')
    return rows


def _native_ranges(rows, final):
    text = final['sections']['.text']
    require(text['type'] == 1 and text['flags'] & 7 == 6,
            'Final native text must be allocated, executable and nonwritable')
    ranges = []
    for row in rows:
        start, count = row['text_base'], row['text_bytes']
        require(type(start) is int and type(count) is int and count > 0 and
                text['address'] <= start < start + count <= text['address'] + text['size'],
                'Native object text is outside the executable section')
        ranges.append(dict(path=row['path'], start=start, end=start + count))
    require(len(ranges) == 77, 'Native text interval inventory differs')
    ordered = sorted(ranges, key=lambda row: row['start'])
    require(all(left['end'] <= right['start'] for left, right in zip(ordered, ordered[1:])),
            'Original and added native object text overlaps')
    return ranges


def _metadata_binding(selected, final):
    """Preserve each complete HIA section in exact selected-object link order."""
    expected = {}
    for path, wanted in zip(selected['object_paths'], selected['object_sha256'], strict=True):
        raw = Path(path).read_bytes()
        require(digest(raw) == wanted, 'Metadata input object changed')
        parsed = original_owner.object_elf(raw)
        for name, section in parsed['sections'].items():
            if not name.startswith('.hia.'):
                continue
            alignment = section['alignment']
            require(section['type'] == 1 and section['flags'] == 0 and
                    type(alignment) is int and alignment > 0 and alignment & (alignment - 1) == 0,
                    'Unsupported HIA metadata geometry')
            row = expected.setdefault(name, dict(data=bytearray(), alignment=1, inputs=[]))
            padding = (-len(row['data'])) % alignment
            row['data'].extend(bytes(padding))
            row['inputs'].append(dict(path=path, offset=len(row['data']), bytes=len(section['data']),
                                      sha256=digest(section['data']), alignment=alignment))
            row['data'].extend(section['data'])
            row['alignment'] = max(row['alignment'], alignment)
    require(set(expected) == {name for name in final['sections'] if name.startswith('.hia.')},
            'Final HIA metadata section inventory differs')
    result = {}
    for name, row in expected.items():
        section = final['sections'][name]
        require(section['data'] == row['data'] and section['size'] == len(row['data']) and
                section['type'] == 1 and section['flags'] == 0 and section['alignment'] == row['alignment'],
                'Complete ordered HIA metadata differs: ' + name)
        result[name] = dict(bytes=len(row['data']), sha256=digest(row['data']),
                            alignment=row['alignment'], inputs=row['inputs'])
    return result


def linked_binding(selected, linked, image):
    selection_owner.verify(selected)
    original = _original(selected)
    paths = [Path(linked).resolve(), Path(image).resolve()]
    before = [path.read_bytes() for path in paths]
    previous = original_owner.linked_binding(original, *paths)
    candidate = selected['provider_binding']['candidate_identity']['object']
    caller = _read_receipt(candidate)
    observed = candidate_owner.inspect_object(caller)
    _same(observed, selected['provider_binding']['caller_metadata'], 'Owned candidate metadata differs')
    metadata = original_owner.object_elf(caller)['sections'][user_contract.SECTION]['data']
    images, additions, metadata_bindings, intervals = [], [], [], []
    for raw, retained in zip(before, previous['images'], strict=True):
        final = original_owner.image_elf(raw)
        require(final['bits'] == retained['bits'], 'Original image class differs')
        require(not any(row['section'] == 0 and row['info'] >> 4 in (1, 2)
                        for row in final['symbols'].values()), 'Linked image contains an undefined global')
        section = final['sections'][user_contract.SECTION]
        require(section['data'] == metadata and section['flags'] == 0,
                'User-view contract was changed or made loadable')
        added = _added_text_binding(selected, final)
        additions.append(added)
        native = [*retained['native'], *added]
        intervals.append(_native_ranges(native, final))
        metadata_bindings.append(_metadata_binding(selected, final))
        images.append({**retained, 'native': native})
    _same(additions[0], additions[1], 'ELF32 conversion changed added text binding')
    _same(intervals[0], intervals[1], 'ELF32 conversion changed native text intervals')
    _same(metadata_bindings[0], metadata_bindings[1], 'ELF32 conversion changed HIA metadata')
    require([row['bits'] for row in images] == [64, 32] and
            all(len(row['native']) == 77 for row in images), 'Complete linked inventory differs')
    direct = user_contract.linked_binding(caller, paths[0],
        imports=candidate_owner.IMPORTS, exports=candidate_owner.EXPORTS)
    require([path.read_bytes() for path in paths] == before, 'Images changed during binding')
    return dict(images=images, preserved_vm_runtime_binding=previous,
        native_text_intervals=intervals[0], complete_hia_metadata=metadata_bindings[0],
        owned_getcwd_frame_binding=direct, owned_getcwd_metadata=dict(section=user_contract.SECTION,
            magic=user_contract.MAGIC.decode(), contract=4, bytes=len(metadata), sha256=digest(metadata),
            identical_in_both_images=True, ordinary_abi_not_substituted=True),
        selected_candidate_providers=selected['selected_candidate_providers'],
        shared_ordinary_providers=selected['shared_ordinary_providers'],
        complete_thirteen_added_texts_bound=True, **COUNTS)


def _run(output, label, arguments, journal, *, pass_fds=()):
    started = time.monotonic()
    command = list(map(str, arguments))
    timed_out = False
    try:
        process = subprocess.run(command, capture_output=True, cwd=output, env={'PATH': ''},
                                 timeout=90, pass_fds=pass_fds)
        stdout, stderr, code = process.stdout, process.stderr, process.returncode
    except subprocess.TimeoutExpired as error:
        stdout, stderr, code, timed_out = error.stdout or b'', error.stderr or b'', None, True
    streams = {}
    for name, data in (('stdout', stdout), ('stderr', stderr)):
        path = output / (label + '.' + name)
        path.write_bytes(data)
        streams[name] = identity(path)
    journal.append(dict(label=label, command=command, cwd=str(output), environment={'PATH': ''},
        timeout_seconds=90, elapsed_seconds=time.monotonic() - started, exit_code=code,
        timed_out=timed_out, inherited_descriptors=list(pass_fds), **streams))
    _write(output / 'commands.json', journal)
    require(not timed_out and code == 0, 'Native tool failed or timed out: ' + label)
    return stdout


def build(output, selection_report, observer, linker):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), commands=[],
        full_linux_acceptance='HOLD', **dict.fromkeys(FALSE_CLAIMS, False), **dict.fromkeys(ZERO_COUNTS, 0))
    try:
        selected, receipt, selection_raw = _read_selection(selection_report)
        observer, linker = Path(observer).resolve(), Path(linker).resolve()
        report.update(selection=receipt, observer=identity(observer), linker=identity(linker),
                      validator=identity(__file__), tools=_tools(_original(selected)))
        report['observer_direct_calls'] = _observer_calls(_read_receipt(report['observer']))
        report['observer_provider_bindings'] = observer_provider_bindings(selected, observer.read_bytes())
        inputs = output / 'inputs'
        inputs.mkdir()
        snapshots = {}
        for name, content in (('selection.json', selection_raw), ('observer.o', observer.read_bytes()),
                              ('linker.ld', linker.read_bytes())):
            (inputs / name).write_bytes(content)
            snapshots[name] = identity(inputs / name)
        report['input_snapshots'] = snapshots
        linked, image = output / 'guest.elf', output / 'guest32.elf'
        with sealed_objects([observer, linker], [report['observer']['sha256'], report['linker']['sha256']]) as host, \
                sealed_objects(selected['object_paths'], selected['object_sha256']) as native:
            _run(output, 'link', [report['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
                '-z', 'max-page-size=0x1000', '-T', host['paths'][1], '-o', linked,
                host['paths'][0], *native['paths']], report['commands'],
                pass_fds=host['descriptors'] + native['descriptors'])
            verify_originals([observer, linker], host['payloads'])
            verify_originals(selected['object_paths'], native['payloads'])
            report['sealed_inputs'] = dict(objects=77, object_sha256=native['sha256'], seals=native['seals'],
                observer_seals=host['seals'], linker_script_seals=host['seals'],
                observer_and_linker_descriptors=list(host['descriptors']),
                native_descriptors=list(native['descriptors']))
        require(not _run(output, 'undefined', [report['tools']['nm']['path'], '-u', linked], report['commands']).strip(),
                'Native image contains undefined symbols')
        _run(output, 'convert', [report['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image], report['commands'])
        report.update(linked=identity(linked), image=identity(image),
                      executable_binding=linked_binding(selected, linked, image),
                      observer_linked_calls=observer_linked_calls(observer.read_bytes(), linked, image),
                      linker_invocations=1, object_inspector_invocations=1, objcopy_invocations=1,
                      subprocess_invocations=3, **COUNTS, **dict.fromkeys(TRUE_CLAIMS, True))
        report['status'] = 'LINKED'
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        _write(output / 'link-report.json', report)
    return report


def verify(report):
    require(report.get('schema') == SCHEMA and report.get('status') == 'LINKED', 'Expected a linked-image report')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported runtime qualification claim: ' + name)
    for name in TRUE_CLAIMS:
        require(report.get(name) is True, 'Missing static image qualification: ' + name)
    for name, expected in {**COUNTS, **dict.fromkeys(ZERO_COUNTS, 0), 'linker_invocations': 1,
            'object_inspector_invocations': 1, 'objcopy_invocations': 1, 'subprocess_invocations': 3}.items():
        selection_owner._integer(report.get(name), expected, name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Whole Linux acceptance differs')
    _same(identity(__file__), report['validator'], 'Image validator identity differs')
    selected, receipt, raw = _read_selection(report['selection']['path'])
    _same(receipt, report['selection'], 'Original selection receipt differs')
    output = Path(report['output']).resolve()
    require(str(output) == report['output'], 'Output path is not canonical')
    expected = {'selection.json': raw, 'observer.o': _read_receipt(report['observer']),
                'linker.ld': _read_receipt(report['linker'])}
    require(set(report['input_snapshots']) == set(expected), 'Link input snapshot inventory differs')
    for name, content in expected.items():
        snapshot = report['input_snapshots'][name]
        require(snapshot['path'] == str(output / 'inputs' / name) and _read_receipt(snapshot) == content,
                'Captured link input differs: ' + name)
    _same(_observer_calls(expected['observer.o']), report['observer_direct_calls'], 'Observer call binding differs')
    _same(observer_provider_bindings(selected, expected['observer.o']), report['observer_provider_bindings'],
          'Observer native provider binding differs')
    _same(_tools(_original(selected)), report['tools'], 'Original native tools differ')
    sealing = report['sealed_inputs']
    _same(sealing['object_sha256'], selected['object_sha256'], 'Sealed object inventory differs')
    selection_owner._integer(sealing['objects'], 77, 'sealed objects')
    for name in ('seals', 'observer_seals', 'linker_script_seals'):
        selection_owner._integer(sealing[name], ALL_SEALS, name)
    host, native = sealing['observer_and_linker_descriptors'], sealing['native_descriptors']
    require(len(host) == 2 and len(native) == 77 and len(set(host + native)) == 79 and
            all(type(fd) is int and fd >= 0 for fd in host + native), 'Sealed descriptor inventory differs')
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    for field, path in (('linked', linked), ('image', image)):
        require(report[field]['path'] == str(path), 'Image path differs')
        _read_receipt(report[field])
    commands = report['commands']
    saved_commands = json.loads((output / 'commands.json').read_bytes(),
        object_pairs_hook=selection_owner._pairs, parse_constant=selection_owner._invalid_constant)
    _same(saved_commands, commands, 'Original tool journal differs')
    expected_commands = [
        [report['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
         '-T', '/proc/self/fd/' + str(host[1]), '-o', str(linked), '/proc/self/fd/' + str(host[0]),
         *['/proc/self/fd/' + str(fd) for fd in native]],
        [report['tools']['nm']['path'], '-u', str(linked)],
        [report['tools']['objcopy']['path'], '-O', 'elf32-i386', str(linked), str(image)],
    ]
    require(len(commands) == 3, 'Native tool invocation inventory differs')
    for index, (row, label, command) in enumerate(zip(commands, ('link', 'undefined', 'convert'), expected_commands, strict=True)):
        _same(row['command'], command, 'Native command arguments differ')
        require(row['label'] == label and row['cwd'] == str(output) and row['environment'] == {'PATH': ''} and
                row['timed_out'] is False, 'Native command context differs')
        selection_owner._integer(row['exit_code'], 0, 'native exit code')
        selection_owner._integer(row['timeout_seconds'], 90, 'native timeout')
        _same(row['inherited_descriptors'], host + native if index == 0 else [], 'Descriptor inheritance differs')
        for stream in ('stdout', 'stderr'):
            require(row[stream]['path'] == str(output / (label + '.' + stream)), 'Native stream path differs')
            content = _read_receipt(row[stream])
            if label == 'undefined' and stream == 'stdout':
                require(not content.strip(), 'Saved native image has undefined symbols')
    _same(linked_binding(selected, linked, image), report['executable_binding'], 'Complete image proof readback differs')
    _same(observer_linked_calls(expected['observer.o'], linked, image), report['observer_linked_calls'],
          'Final observer call readback differs')
    _read_receipt(receipt)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'selection-report', 'observer', 'linker', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    supplied = (args.output, args.selection_report, args.observer, args.linker)
    if args.verify_report is not None:
        if any(path is not None for path in supplied):
            parser.error('--verify-report cannot be combined with link inputs')
        raw = args.verify_report.read_bytes()
        result = verify(selection_owner._read_json(raw))
        require(args.verify_report.read_bytes() == raw, 'Saved link report changed during readback')
    else:
        if any(path is None for path in supplied):
            parser.error('output, selection-report, observer and linker are required')
        result = build(*supplied)
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
