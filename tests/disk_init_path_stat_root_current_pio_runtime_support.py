#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the original four owned-pio cases on an explicit current103 image.

The original program generator, case runner, frame dumper and independent
oracle remain unchanged. Complete current/transport verification precedes each
run; the retained and active positional contracts are bound without a legacy report.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import time
from types import ModuleType

if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 owned-pio qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_getcwd_owned_current_runtime_support as common
import disk_init_path_stat_root_current_runtime_support as root_runtime
import author_disk_init_path_stat_root_current_pio as authored
import test_disk_init_owned_pio_runtime as original
import disk_init_owned_pio_runtime_support as oracle
import disk_init_usercopy_frame_build_support as old_caller
import disk_init_path_stat_root_successor_build_support as active_caller
import userviews_contract
from hia_link_views_support import abi_records

support, current, transport = common.support, common.current, common.transport
_predictions, _observe = original.predictions, original.observe
_run_case, _program, _expected, _plan = original.run_case, oracle.user_program, oracle.expected, oracle.plan
require, same, integer = common.require, common.same, common.integer
read_json, read_receipt, file_identity = common.read_json, common.read_receipt, common.file_identity
sha, write_json = common.sha, common.write_json
SCHEMA = 'heptakernel.disk-init-path-stat-root-current-pio-qualification.v1'
ANCESTOR_SCHEMA = 'heptakernel.current103-pio-ancestor-binding.v1'
DIRECT_PROVIDERS = ('vfs_pio_preflight', 'vfs_pread_stage', 'vfs_pio_commit')
PROVIDER_SPECS = {
    'vfs_pio_preflight': ([6, 7], 1, 10),
    'vfs_exec_pio_syscalls': ([6, 7, 7], 3, 14),
    'vfs_pread_stage': ([6, 7, 7], 1, 14),
    'vfs_pio_commit': ([7, 7, 7], 1, 14),
}
PROVIDER_IMPORTS = {
    'vfs_pio_preflight': (), 'vfs_exec_pio_syscalls': (),
    'vfs_pread_stage': ('vfs_pio_preflight',),
    'vfs_pio_commit': ('vfs_pio_preflight', 'vfs_exec_pio_syscalls'),
}
PINS = {
    'tests/test_disk_init_owned_pio_runtime.py':
        'e415789ff4d5eccb9377045a990cd1df754721205756ec238ea55b3ce3beb65d',
    'tests/disk_init_owned_pio_runtime_support.py':
        'e79212b9b586644cc4f71a43d95ec804de5186954a9a827e7a38f5cb78c5c664',
    'tests/disk_init_usercopy_runtime_support.py':
        '06f7d33b522690a7ae369cd30c9da5af81270b5cf5d2a4e523edc2c5d50ef969',
    'tests/test_x86_vfs_pio_preflight.py':
        '75c9bd7481e8a527fe26913ea572e4beca343dd47e5d6a7a325a947a4381202e',
}
FALSE_CLAIMS = common.FALSE_CLAIMS + (
    'general_usercopy_or_linux_compatibility_qualified', 'path_metadata_usercopy_qualified',
    'supervisor_fault_recovery_qualified', 'scheduler_or_smp_qualified',
    'initial_six_frame_release_qualified', 'live_guest_memory_modified',
)
TOTAL_FIELDS = (
    'actual_syscalls', 'completed_returns', 'positional_syscalls', 'owned_positional_syscalls',
    'pread_syscalls', 'pwrite_syscalls', 'native_copied_bytes', 'actual_positive_transfers',
    'short_positive_transfers', 'zero_prefix_refusals', 'two_segment_transfers',
    'noncontiguous_two_segment_transfers', 'full_page_transfers', 'errno_returns',
    'complete_return_register_bytes_compared', 'exact_intermediate_snapshot_bytes',
    'complete_initial_user_frame_bytes_compared', 'complete_anonymous_physical_bytes_compared',
    'complete_vfs_context_bytes_compared', 'complete_private_request_bytes_compared',
    'complete_plan_bytes_compared', 'whole_vm_publication_bytes_compared',
)


def oracle_binding():
    derivation = authored.check()
    root_binding = root_runtime.oracle_binding()
    ordinary = common.oracle_binding()
    sources = {}
    for name, expected in PINS.items():
        row = file_identity(ROOT / name)
        require(row['sha256'] == expected, 'Unchanged owned-pio oracle differs: ' + name)
        sources[name] = row
    require(original.support is support and original.oracle is oracle and
            oracle.support is support, 'Original owned-pio module identity differs')
    require(_predictions is original.predictions and _observe is original.observe and
            _run_case is original.run_case and _program is oracle.user_program and
            _expected is oracle.expected and _plan is oracle.plan,
            'Original owned-pio observer aliases differ')
    for owner, names in ((original, ('run_case', 'observe', 'predictions', 'frame_dumper')),
                         (oracle, ('user_program', 'expected', 'plan'))):
        for name in names:
            require(getattr(owner, name).__globals__ is vars(owner),
                    'Original owned-pio function globals differ: ' + name)
    for variant in ('a', 'b'):
        require(all((row['nr'] & 0xffffffff) != 79 for row in oracle.plan(variant)),
                'The original pio cohort unexpectedly contains getcwd')
    return dict(ordinary=ordinary, sources=sources, original_globals_mutated=False,
        source_derivation=derivation, current103_oracle_binding=root_binding,
        original_case_runner='test_disk_init_owned_pio_runtime.run_case',
        original_oracle='test_disk_init_owned_pio_runtime.observe',
        original_program_generator='disk_init_owned_pio_runtime_support.user_program',
        owned_getcwd_syscalls=0)


def case_matrix():
    return [dict(name=board + '-' + variant, board=board, variant=variant, kind='positive',
                 ram_mib=64 if variant == 'a' else 32,
                 block_size=1024 if variant == 'a' else 4096,
                 module_bytes=0 if variant == 'a' else 1024)
            for board in ('pc', 'q35') for variant in ('a', 'b')]


def pio_contract(records, name, kind, contract, calls):
    require(name in PROVIDER_SPECS, 'Unexpected positional provider contract')
    found = [row for row in records if row.get('name') == name and row.get('kind') == kind]
    require(len(found) == 1, 'Expected one original positional contract record: ' + name)
    row = found[0]; parameters, result, effects = PROVIDER_SPECS[name]
    same(row['parameters'], parameters, 'Positional parameter contract differs: ' + name)
    for field, value in (('kind', kind), ('result', result), ('effects', effects),
                         ('register_words', 2 * len(parameters)), ('contract', contract), ('calls', calls)):
        integer(row[field], value, 'pio ' + name + ' ' + field)
    return row


def provider_contract(records, name):
    imports = PROVIDER_IMPORTS[name]
    require(len(records) == 1 + len(imports), 'Positional provider record inventory differs: ' + name)
    require([r.get('name') for r in records if r.get('kind') == 2] == [name] and
            sorted(r.get('name') for r in records if r.get('kind') == 1) == sorted(imports),
            'Positional provider exports/imports differ: ' + name)
    exported = pio_contract(records, name, 2, 1, 0)
    imported = {target: pio_contract(records, target, 1, 1, 1) for target in imports}
    return dict(export=exported, imports=imported)


def bound_text(path, expected_sha256, final, saved):
    """Reread and relocate one complete object against one actual final ELF."""
    path = Path(path)
    raw = path.read_bytes()
    require(sha(raw) == expected_sha256, 'Retained pio object bytes differ')
    parsed = current.current.object_elf(raw)
    text = parsed['sections']['.text']
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    require(exports, 'Pio object has no executable export')
    bases = set()
    for name, row in exports.items():
        target = final['symbols'][name]
        require(target['section'] == final['sections']['.text']['index'] and
                all(target[k] == row[k] for k in ('info', 'other', 'size')),
                'Pio export declaration differs')
        bases.add(target['value'] - row['value'])
    require(len(bases) == 1, 'Pio object text was split')
    address = bases.pop(); wanted = bytearray(text['data']); relocations = []; touched = set()
    for name, row in parsed['sections'].items():
        require(not row['size'] or row['type'] not in (4, 9) or name == '.rela.text',
                'Unexpected pio object relocation section')
    relocation = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
    require(relocation['size'] % 24 == 0, 'Pio relocation size differs')
    for offset in range(0, relocation['size'], 24):
        at, info, addend = struct.unpack_from('<QQq', relocation['data'], offset)
        require(info & 0xffffffff == 4 and addend == -4 and 1 <= at and at + 4 <= len(wanted)
                and wanted[at - 1] == 0xe8 and wanted[at:at + 4] == bytes(4),
                'Pio relocation is not an unresolved rel32 call')
        cells = set(range(at, at + 4))
        require(not touched & cells, 'Pio relocations overlap'); touched |= cells
        name = parsed['records'][info >> 32]['name']; symbol = final['symbols'][name]
        require(symbol['section'] == final['sections']['.text']['index'] and
                symbol['info'] == 18 and symbol['other'] == 0, 'Pio provider is not executable')
        displacement = symbol['value'] + addend - address - at
        require(-(1 << 31) <= displacement < 1 << 31, 'Pio displacement overflows')
        struct.pack_into('<i', wanted, at, displacement)
        relocations.append(dict(offset=at, target=name, address=symbol['value'], displacement=displacement))
    require(current.current.disk.block.section_bytes_at(final, address, len(wanted)) == wanted,
            'Complete linked pio object text differs')
    actual = dict(path=str(path), object_sha256=expected_sha256, text_base=address,
        text_bytes=len(wanted), original_text_sha256=sha(text['data']), loaded_text_sha256=sha(wanted),
        exports={name: final['symbols'][name]['value'] for name in exports}, relocations=relocations)
    for name, value in actual.items():
        same(saved[name], value, 'Saved complete pio text binding differs: ' + name)
    require(path.read_bytes() == raw, 'Pio object changed during readback')
    return actual


def ancestor_binding(image):
    """Bind both real callers and the complete four-provider positional graph."""
    original_receipt = image['inputs']['original']
    ancestor = read_json(read_receipt(original_receipt))
    require(ancestor.get('schema') == current.current.SCHEMA and ancestor.get('status') == 'COMPILED',
            'Expected the real retained101 native ancestor')
    integer(ancestor['linked_object_count'], 101, 'retained native objects')
    integer(ancestor['preserved_vm_runtime_native']['linked_object_count'], 64, 'retained VM objects')
    paths, hashes = image['inventory']['object_paths'], image['inventory']['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 103, 'Current native inventory differs')
    same(paths[:101], ancestor['object_paths'], 'Retained pio ancestor object order differs')
    same(hashes[:101], ancestor['object_sha256'], 'Retained pio ancestor object bytes differ')
    old = ancestor['usercopy_frame']['native']
    require(old['path'] == paths[75] and old['object_sha256'] == hashes[75],
            'Retained owned-pio caller is outside the original slot')
    caller_contracts = {}
    for label, index, owner in (('retained', 75, old_caller), ('active', 102, active_caller)):
        raw = Path(paths[index]).read_bytes()
        require(sha(raw) == hashes[index], 'Owned-pio caller object changed')
        if label == 'retained':
            signatures = dict(imports=owner.IMPORTS, exports=owner.EXPORTS)
        else:
            declared = active_caller.author.check()['owned']
            signatures = {key: {name: (list(value[0]), *value[1:])
                for name, value in declared[key].items()} for key in ('imports', 'exports')}
        contract = userviews_contract.inspect_object(raw, **signatures)
        if label == 'retained':
            same(contract, old['contract'], 'Retained caller contract differs')
        else:
            same(contract, image['executable_binding']['added_text'][1]['contract'],
                 'Active caller contract differs')
        caller_contracts[label] = {name: pio_contract(contract['records'], name, 1, 4, 2)
                                   for name in DIRECT_PROVIDERS}
    preserved = image['executable_binding']['preserved_101_binding']
    integer(preserved['total_native_object_count'], 101, 'retained linked-image gate')
    ordinary_bindings = []
    for name in DIRECT_PROVIDERS:
        imported = [row for row in ancestor['ordinary_usercopy_import_bindings'] if row['name'] == name]
        require(len(imported) == 1, 'Missing original positional provider binding: ' + name)
        parameters, result, effects = PROVIDER_SPECS[name]
        same(imported[0], dict(name=name, caller_contract=4, provider_contract=1,
             parameters=parameters, result=result, effects=effects), 'Ordinary pio binding differs: ' + name)
        ordinary_bindings.append(imported[0])
    saved_images = image['executable_binding']['images']
    require(len(saved_images) == 2 and all(len(row['native']) == 103 for row in saved_images),
            'Both complete current images are required')
    first = saved_images[0]['native']; provider_indices = {}; provider_contracts = {}
    for name in PROVIDER_SPECS:
        selected = [(index, row) for index, row in enumerate(first[:101]) if name in row['exports']]
        require(len(selected) == 1, 'Expected one retained positional provider: ' + name)
        index, provider = selected[0]
        require(provider['path'] == paths[index] and provider['object_sha256'] == hashes[index],
                'Positional provider is outside the retained inventory: ' + name)
        raw = Path(paths[index]).read_bytes()
        require(sha(raw) == hashes[index], 'Positional provider object changed: ' + name)
        provider_contracts[name] = provider_contract(abi_records(Path(paths[index])), name)
        require(Path(paths[index]).read_bytes() == raw, 'Positional provider changed during ABI readback')
        provider_indices[name] = index
    require(len(set(provider_indices.values())) == 4 and
            not {75, 101, 102} & set(provider_indices.values()), 'Positional provider object inventory is ambiguous')
    images = []
    for image_name, saved in zip(('linked', 'image'), saved_images, strict=True):
        final = current.current.image_elf(read_receipt(image[image_name]))
        integer(saved['bits'], 64 if image_name == 'linked' else 32, 'image bits')
        require(final['bits'] == saved['bits'], 'Image native binding differs')
        callers = {label: bound_text(paths[index], hashes[index], final, saved['native'][index])
                   for label, index in (('retained', 75), ('active', 102))}
        providers = {name: bound_text(paths[index], hashes[index], final, saved['native'][index])
                     for name, index in provider_indices.items()}
        for name in DIRECT_PROVIDERS:
            target = final['symbols'][name]['value']
            for label in ('retained', 'active'):
                calls = [row for row in callers[label]['relocations'] if row['target'] == name]
                require(len(calls) == 2 and all(row['address'] == target for row in calls),
                        'A caller does not bind both retained positional call sites: ' + name)
        for name, bound in providers.items():
            require(bound['exports'][name] == final['symbols'][name]['value'], 'Positional provider address differs')
            require(len(bound['relocations']) == len(PROVIDER_IMPORTS[name]),
                    'Positional provider relocation inventory differs: ' + name)
            for target in PROVIDER_IMPORTS[name]:
                calls = [row for row in bound['relocations'] if row['target'] == target]
                require(len(calls) == 1 and calls[0]['address'] == final['symbols'][target]['value'],
                        'Positional provider dependency is not the retained target: ' + name + ' -> ' + target)
        images.append(dict(image=image[image_name], bits=final['bits'], callers=callers, providers=providers))
    same(images[0]['callers'], images[1]['callers'], 'ELF32 pio caller text binding differs')
    same(images[0]['providers'], images[1]['providers'], 'ELF32 positional provider closure differs')
    return dict(schema=ANCESTOR_SCHEMA, original_native_report=original_receipt,
        original_native_objects=101, original_vm_objects=64, active_native_objects=103,
        caller_contracts=caller_contracts, provider_contracts=provider_contracts,
        ordinary_import_bindings=ordinary_bindings, provider_indices=provider_indices, images=images,
        complete_provider_closure=list(PROVIDER_SPECS),
        both_callers_bound_to_same_retained_providers=True, complete_object_bytes_reread=True,
        original_101_gate_required=True, legacy_runtime_report_created=False)


def prerequisites(image_path, transport_path):
    inputs = root_runtime.prerequisites(image_path, transport_path)
    inputs['pio_oracle_binding'] = oracle_binding()
    inputs['pio_ancestor_binding'] = ancestor_binding(inputs['image'])
    return inputs


def source_records(image, proof):
    rows = root_runtime.source_records(image, proof)
    paths = {Path(__file__).resolve(), ROOT / 'tests/test_disk_init_path_stat_root_current_pio_runtime.py',
             ROOT / 'tests/test_disk_init_path_stat_root_current_pio_runtime_support.py'}
    paths.add(ROOT / authored.CONTRACT)
    paths.update(ROOT / name for name in authored.PINS)
    modules, seen = [original, oracle, old_caller, active_caller, userviews_contract,
                     root_runtime, authored], set()
    while modules:
        module = modules.pop()
        if id(module) in seen:
            continue
        seen.add(id(module)); name = getattr(module, '__file__', None)
        if name is None:
            continue
        path = Path(name).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            continue
        paths.add(path)
        modules.extend(value for value in vars(module).values() if isinstance(value, ModuleType))
    for path in sorted(paths):
        require(path.is_relative_to(ROOT) and not path.is_symlink(), 'Pio source is outside the repository')
        name = str(path.relative_to(ROOT)); row = file_identity(path)
        if name in rows:
            same(rows[name], row, 'Pio source identity collision')
        rows[name] = row
    return dict(sorted(rows.items()))


def capture_inputs(output, inputs):
    root = Path(output) / 'inputs'; root.mkdir()
    records = source_records(inputs['image'], inputs['proof'])
    for name, row in records.items():
        path = root / 'source' / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(read_receipt(row))
    for name in ('image', 'transport'):
        (root / (name + '-report.json')).write_bytes(read_receipt(inputs[name + '_report']))
    return records


def check_inputs(report, *, full=False):
    image_raw = read_receipt(report['image_report']); proof_raw = read_receipt(report['transport_report'])
    image, proof = read_json(image_raw), read_json(proof_raw)
    same(proof['image_report'], report['image_report'], 'Saved pio transport/image ancestry differs')
    same(root_runtime.observer_view(image, proof), report['observer_view'], 'Saved pio observer view differs')
    same(oracle_binding(), report['pio_oracle_binding'], 'Original pio oracle differs')
    same(ancestor_binding(image), report['pio_ancestor_binding'], 'Current pio ancestor binding differs')
    rows = source_records(image, proof)
    same(rows, report['source_inputs'], 'Complete pio source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json', 'transport-report.json'} | {'source/' + n for n in rows}
    found = set()
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'Pio input snapshot contains a symlink')
        if path.is_file():
            found.add(str(path.relative_to(root)))
    require(found == expected, 'Pio input snapshot inventory differs')
    for name, row in rows.items():
        require((root / 'source' / name).read_bytes() == read_receipt(row), 'Pio input snapshot changed')
    require((root / 'image-report.json').read_bytes() == image_raw and
            (root / 'transport-report.json').read_bytes() == proof_raw, 'Pio prerequisite snapshot changed')
    if full:
        verified = prerequisites(report['image_report']['path'], report['transport_report']['path'])
        for name in ('image_report', 'transport_report', 'pio_oracle_binding', 'pio_ancestor_binding'):
            same(verified[name], report[name], 'Recomputed pio prerequisite differs: ' + name)
        same(verified['view'], report['observer_view'], 'Recomputed pio observer view differs')
    require(read_receipt(report['image_report']) == image_raw and
            read_receipt(report['transport_report']) == proof_raw, 'Pio prerequisite changed during readback')
    return report['observer_view']


def launch_binding(output, case, machine, wrapper, image, fixture, module):
    output = Path(output); argv = machine['command']
    require(type(argv) is list and all(type(x) is str for x in argv), 'Pio QEMU argv is invalid')
    qmp = [value for value in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+', value)]
    require(len(qmp) == 1 and int(qmp[0].rsplit('=', 1)[1]) >= 3, 'Pio QMP descriptor differs')
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    expected = [str(wrapper), '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64',
        '-smp', '1', '-m', str(case['ram_mib']) + 'M', '-nodefaults', '-no-user-config',
        '-display', 'none', '-serial', 'none', '-no-reboot', '-kernel', image['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': False, 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': False, 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(output / 'debug.log'),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug', '-chardev', qmp[0],
        '-mon', 'chardev=qmp,mode=control', '-d', 'int', '-D', str(output / 'hardware.log')]
    if module is not None:
        expected += ['-initrd', str(module)]
    same(argv, expected, 'Actual pio QEMU argv differs')
    same(machine['image'], image, 'Pio machine image differs')
    require(machine['readonly_media'] is False, 'Original pio media policy differs')
    integer(machine['returncode'], 0, 'pio QEMU exit')
    integer(machine['timeout_seconds'], 300, 'pio QEMU timeout')
    require(machine['stopped_reason'] == 'user-owned-pause-loop' and
            machine['live_user_observed_at_cpl3'] is True, 'Pio machine observation boundary differs')
    return dict(complete_actual_argv_bound=True, image=image, board=case['board'], ram_mib=case['ram_mib'],
        argv_sha256=sha(json.dumps(argv, separators=(',', ':')).encode()), readonly_media=False,
        stopped_reason='user-owned-pause-loop')


def journal_binding(output, case, machine, view, fixture):
    """Bind all initial and independently predicted anonymous pages to QMP."""
    output = Path(output); journal = output / 'qmp.jsonl'
    records = [read_json(line) for line in journal.read_bytes().splitlines()]
    require(records and records[0]['kind'] == 'greeting', 'Missing pio QMP greeting')
    times = [row['monotonic_ns'] for row in records]
    require(all(type(n) is int for n in times) and times == sorted(times), 'Pio QMP time ordering differs')
    require(machine['started_monotonic_ns'] <= times[0] <= times[-1] <= machine['finished_monotonic_ns'],
            'Pio QMP journal is outside this execution')
    requests, replies = [], {}
    for row in records:
        require(row['kind'] in ('greeting', 'request', 'response'), 'Unknown pio QMP journal row')
        value = row['value']
        if row['kind'] == 'response' and 'id' in value:
            require(type(value['id']) is int and 1 <= value['id'] <= len(requests) and value['id'] not in replies,
                    'Pio QMP response is duplicated or precedes its request')
            require('return' in value and 'error' not in value, 'Pio QMP request did not succeed')
            replies[value['id']] = value['return']
        if row['kind'] != 'request':
            continue
        require(set(value) in ({'execute', 'id'}, {'execute', 'id', 'arguments'}), 'Pio QMP request fields differ')
        integer(value['id'], len(requests) + 1, 'pio QMP request sequence')
        execute = value['execute']
        require(execute in ('qmp_capabilities', 'human-monitor-command', 'stop', 'cont', 'query-status', 'quit'),
                'Pio QMP command is outside the read-only vocabulary')
        if execute == 'human-monitor-command':
            require(set(value['arguments']) == {'command-line'}, 'Pio HMP arguments differ')
            text = value['arguments']['command-line']
            require(text in ('info registers', 'info pic') or re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+', text) or
                    re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"', text),
                    'Pio HMP command is outside the read-only vocabulary')
        else:
            require('arguments' not in value, 'Unexpected pio QMP arguments')
        requests.append(value)
    require(requests and requests[0]['execute'] == 'qmp_capabilities' and requests[-1]['execute'] == 'quit' and
            set(replies) == set(range(1, len(requests) + 1)), 'Pio QMP request/response closure differs')
    stops = [row['id'] for row in requests if row['execute'] == 'stop']
    require(stops, 'Missing pio external stop'); last_stop = stops[-1]
    require(not any(row['execute'] == 'cont' and row['id'] > last_stop for row in requests),
            'Pio QEMU resumed after final observation stop')
    require(any(row['execute'] == 'query-status' and row['id'] > last_stop and
                type(replies[row['id']]) is dict and replies[row['id']].get('running') is False
                for row in requests), 'Missing pio stopped-state readback')
    for name, command, filename in (('cpu_registers_snapshot', 'info registers', 'cpu-registers.txt'),
                                    ('pic_registers_snapshot', 'info pic', 'pic-registers.txt')):
        row = machine[name]; require(row['path'] == str(output / filename), 'Pio CPU/PIC path differs')
        text = read_receipt(row).decode()
        require(any(r['execute'] == 'human-monitor-command' and r['arguments']['command-line'] == command and
                    r['id'] > last_stop and replies[r['id']] == text for r in requests), 'Pio CPU/PIC reply differs')
        if command == 'info registers':
            same(support.cpu_registers(text), machine['cpu'], 'Pio full CPU parse differs')
    symbols = view['physical_binding']['symbols']
    loader, initial, claimed, expected = _predictions(machine, symbols, fixture)
    initial_pages, anonymous_pages = claimed['physical_pages'], sorted(expected['vm'].contents)
    require(len(initial_pages) == len(set(initial_pages)) == 6, 'Pio initial frame prediction differs')
    require(all(type(p) is int and p >= 0 and p % 4096 == 0 for p in initial_pages + anonymous_pages) and
            not set(initial_pages) & set(anonymous_pages), 'Pio page predictions overlap or are unaligned')
    same(machine['user_memory_dump_prediction'], dict(physical_pages=initial_pages, bytes=24576,
        from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False),
        'Pio initial pages were not independently predicted')
    same(machine['owned_pio_page_prediction'], dict(initial_frames=initial_pages, anonymous_frames=anonymous_pages,
        actual_loader_rows=loader['rows'], actual_loader_modules=loader['modules'],
        original_metadata_sha256=sha(initial['metadata']), from_requests_and_independent_allocator=True,
        from_native_reply_or_page_tables=False, includes_freed_pages_with_retained_contents=True),
        'Pio anonymous frames were not independently predicted')
    geometry = {'low-memory': (0, 1048576),
        'kernel-memory': (symbols['__kernel_start'], symbols['__kernel_end'] - symbols['__kernel_start']),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'dma-reservation': (0x5df000, 0xb000), 'context-reservation': (0x5ef000, 0x2000),
        'snapshot-reservation': (0x7ff000, 0x402000)}
    geometry.update({'allocated-user-' + n: (p, 4096) for n, p in zip(support.USER_FRAME_NAMES, initial_pages, strict=True)})
    geometry.update({f'owned-pio-anonymous-{p:08x}': (p, 4096) for p in anonymous_pages})
    require(len(loader['modules']) == int(bool(case['module_bytes'])), 'Pio module inventory differs')
    if case['module_bytes']:
        # predictions() uses the unchanged PMM parser: (start, end) pairs,
        # rather than the separate support.handoff() display dictionaries.
        module = loader['modules'][0]
        require(type(module) is tuple and len(module) == 2 and
                all(type(value) is int for value in module) and
                0 <= module[0] < module[1] <= 0xffffffff, 'Pio module endpoint pair differs')
        first, last = module
        integer(last - first, case['module_bytes'], 'pio module bytes')
        geometry['module-0'] = (first, last - first)
    declared = machine['dumps']; require(set(declared) == set(geometry), 'Complete pio dump inventory differs')
    expected_commands = {}
    def bind_dump(name, row, pair, directory, final):
        require((row['address'], row['bytes']) == pair and row['file']['path'] == str(directory / (name + '.bin')),
                'Pio dump geometry or path differs: ' + name)
        integer(row['bytes'], len(read_receipt(row['file'])), 'pio dump bytes')
        text = f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
        require(text not in expected_commands, 'Duplicate pio dump request')
        expected_commands[text] = (row, final)
    for name, pair in geometry.items():
        bind_dump(name, declared[name], pair, output, True)
    early_dir = output / 'user-memory-prediction'; early = read_json((early_dir / 'prediction.json').read_bytes())
    same(early['physical_pages'], initial_pages, 'Early pio initial frame prediction differs')
    require(early['from_actual_loader_records_and_independent_allocator'] is True and
            early['from_native_claim_receipt'] is False and early['physical_frame_contents_used_for_prediction'] is False,
            'Early pio allocation prediction used native results')
    early_geometry = {'low-memory': (0, 1048576),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
    require(set(early['inputs']) == set(early_geometry), 'Pio early prediction input inventory differs')
    for name, pair in early_geometry.items():
        bind_dump(name, early['inputs'][name], pair, early_dir, False)
    observed = {}
    for request in requests:
        if request['execute'] != 'human-monitor-command':
            continue
        text = request['arguments']['command-line']
        if not text.startswith('pmemsave '):
            continue
        require(text in expected_commands and text not in observed, 'Unbound or duplicate pio memory dump')
        row, final = expected_commands[text]
        same(replies[request['id']], row['monitor_response'], 'Pio dump monitor response differs')
        require(not final or request['id'] > last_stop, 'Pio final dump precedes final stop')
        observed[text] = request['id']
    require(set(observed) == set(expected_commands), 'A pio dump lacks its QMP request')
    return dict(qmp_log=file_identity(journal), requests=len(requests), dump_requests=len(observed),
        anonymous_pages=len(anonymous_pages), initial_pages=6, complete_dump_request_response_binding=True,
        independent_anonymous_frame_prediction=True, guest_memory_or_register_writes=0)


def program_binding(output, program, case, frozen):
    output = Path(output); directory = output / 'program'
    require(program['path'] == str(directory / 'init.elf'), 'Pio program belongs to another case')
    raw = read_receipt({key: program[key] for key in ('path', 'bytes', 'sha256')})
    same(read_json((directory / 'program.json').read_bytes()), program, 'Saved pio program metadata differs')
    plan = oracle.plan(case['variant']); same(program['plan'], plan, 'Original pio syscall plan differs')
    integer(program['actual_syscall_goal'], len(plan), 'pio program call count')
    integer(program['frozen_monotonic_ns'], frozen, 'pio program freeze')
    integer(program['snapshot_record_bytes'], oracle.SNAPSHOT_BYTES, 'pio snapshot bytes')
    require(program['variant'] == case['variant'] and program['bad_magic'] is False and
            type(program['created_monotonic_ns']) is int and program['created_monotonic_ns'] > frozen,
            'Pio user program mode or freeze differs')
    integer(program['elf_kind'], 2, 'pio ELF kind')
    names = {'source': 'user.S', 'object': 'user.o', 'linked': 'user-linked.elf', 'syscall_plan': 'syscall-plan.bin'}
    for name, filename in names.items():
        require(program[name]['path'] == str(directory / filename), 'Pio program input path differs')
        read_receipt(program[name])
    fields = ('nr', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9', 'action')
    require(read_receipt(program['syscall_plan']) == b''.join(support.words(*(row[n] for n in fields)) for row in plan),
            'Pio binary syscall plan differs')
    commands = common.json_value((directory / 'commands.json').read_bytes())
    same(commands, program['commands'], 'Pio user-program command journal differs')
    expected = [
        ('assemble-user', ['as', '--64', '-I', str(directory), '-o', str(directory / 'user.o'), str(directory / 'user.S')]),
        ('link-user', ['ld', '-nostdlib', '-z', 'noexecstack', '-Ttext=' + hex(program['entry']),
                       '--entry=_start', '-o', str(directory / 'user-linked.elf'), str(directory / 'user.o')]),
        ('disassemble-user', ['objdump', '-dr', str(directory / 'user-linked.elf')]),
    ]
    require(len(commands) == len(expected), 'Pio user-program command count differs')
    for row, (label, argv) in zip(commands, expected, strict=True):
        same(row['argv'], argv, 'Pio user-program actual argv differs'); integer(row['exit'], 0, 'user tool exit')
        for stream in ('stdout', 'stderr'):
            path = directory / (label + '.' + stream)
            require(row[stream] == str(path) and sha(path.read_bytes()) == row[stream + '_sha256'],
                    'Pio user-program tool output differs')
    return raw


def check_case(output, case, result, report, view, *, replay):
    output = Path(output)
    require(result.get('status') == 'PASS', 'Original pio case did not pass')
    same(result['case'], case, 'Pio case inventory differs')
    same(result['runtime_image'], view['executable']['image'], 'Pio case image differs')
    program, fixture, machine = result['program'], result['fixture'], result['machine']
    frozen = report['all_inputs_frozen_monotonic_ns']
    raw = program_binding(output, program, case, frozen)
    same(fixture['program'], program, 'Pio fixture/program metadata differ')
    require(fixture['image'] == str(output / 'disk/ext2.img'), 'Pio disk belongs to another case')
    same(read_json((output / 'disk/runtime-fixture.json').read_bytes()), fixture, 'Saved pio fixture differs')
    same(read_json((output / 'machine.json').read_bytes()), machine, 'Saved pio machine differs')
    integer(fixture['block_size'], case['block_size'], 'pio ext2 block size')
    require(fixture['missing_second'] is False and result['program_created_after_runtime_and_observer_freeze'] is True and
            result['disk_unchanged'] is True and result['external_qmp_quit'] is True and
            result['guest_memory_or_register_mutation'] is False, 'Original pio execution scope differs')
    require(machine['started_monotonic_ns'] > program['created_monotonic_ns'] and
            machine['finished_monotonic_ns'] >= machine['stopped_monotonic_ns'] >= machine['started_monotonic_ns'],
            'Pio machine predates its input freeze')
    disk = Path(fixture['image']).read_bytes()
    require(sha(disk) == fixture['image_sha256'] == result['disk_before_sha256'] == result['disk_after_sha256'],
            'Pio backing disk changed')
    integer(result['backing_disk_bytes_compared'], len(disk), 'pio backing disk bytes')
    module = None
    if case['module_bytes']:
        module = output / 'module.bin'
        require(result['module']['path'] == str(module), 'Pio module belongs to another case')
        integer(len(read_receipt(result['module'])), case['module_bytes'], 'pio boot module bytes')
    else:
        require(result['module'] is None, 'Unexpected pio boot module')
    launch = launch_binding(output, case, machine, report['tools']['qemu']['path'],
                            view['executable']['image'], fixture, module)
    journal = journal_binding(output, case, machine, view, fixture)
    observations = result['observations']
    same(read_json((output / 'observations.json').read_bytes()), observations, 'Saved pio observations differ')
    if replay:
        with tempfile.TemporaryDirectory(prefix='hepta-current103-pio-replay-') as name:
            destination = Path(name)
            for filename in ('debug.log', 'hardware.log'):
                (destination / filename).write_bytes((output / filename).read_bytes())
            observed = _observe(destination, view, fixture, machine, module)
            same(observed, observations, 'Unchanged complete pio oracle replay differs')
            for filename in ('expected-calls.json', 'expected-memory.json'):
                require((destination / filename).read_bytes() == (output / filename).read_bytes(),
                        'Pio independent replay output differs: ' + filename)
    check_observations(case, observations)
    require(raw == read_receipt({k: program[k] for k in ('path', 'bytes', 'sha256')}),
            'Pio program changed during readback')
    tail = root_runtime.active_context_tail(machine, view)
    return dict(launch=launch, journal=journal, original_oracle_replayed=replay, **tail)


def check_observations(case, observations):
    require(observations.get('status') == 'PASS' and observations.get('full_linux_acceptance') == 'HOLD',
            'Pio observation status differs')
    plan = oracle.plan(case['variant'])
    calls = [row for row in plan if (row['nr'] & 0xffffffff) in (17, 18)]
    owned = [row for row in calls if not support.COPY <= row['rsi'] < support.COPY + 4096]
    for name, value in (('actual_syscalls', len(plan)), ('completed_returns', len(plan)),
                        ('positional_syscalls', len(calls)), ('owned_positional_syscalls', len(owned)),
                        ('pread_syscalls', sum((row['nr'] & 0xffffffff) == 17 for row in plan)),
                        ('pwrite_syscalls', sum((row['nr'] & 0xffffffff) == 18 for row in plan)),
                        ('full_page_transfers', 0 if case['variant'] == 'a' else 3),
                        ('complete_return_register_bytes_compared', len(plan) * 160)):
        integer(observations[name], value, 'fixed pio case ' + name)
    for name in ('original_integer_registers_preserved', 'legacy_copy_window_retained',
                 'expected_physical_addresses_from_loader_and_requests', 'all_anonymous_pages_released',
                 'initial_six_frames_retained', 'all_transferred_physical_pages_observed_in_full',
                 'permission_failures_checked_before_data_access', 'positional_usercopy_qualified',
                 'explicit_64bit_offsets_preserved', 'shared_cursors_checked_by_seek_returns',
                 'canonical_state_compared_at_final_observation'):
        require(observations[name] is True, 'Missing original pio observation: ' + name)
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                 'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified'):
        require(observations[name] is False, 'Unsupported pio observation: ' + name)
    integer(observations['actual_supervisor_page_faults'], 0, 'pio guest page faults')
    for name in TOTAL_FIELDS:
        require(type(observations[name]) is int and observations[name] >= 0, 'Invalid pio total: ' + name)


def totals(results):
    require(len(results) == 4, 'The complete original four-case pio cohort is required')
    for case, result in zip(case_matrix(), results, strict=True):
        same(result['case'], case, 'Fixed pio case order differs')
        require(result['status'] == 'PASS', 'A fixed pio case failed')
        check_observations(case, result['observations'])
    totals = {name: sum(result['observations'][name] for result in results) for name in TOTAL_FIELDS}
    for name, value in dict(actual_syscalls=150, completed_returns=150, full_page_transfers=6,
                            complete_return_register_bytes_compared=24000).items():
        integer(totals[name], value, 'complete original pio total ' + name)
    require(totals['noncontiguous_two_segment_transfers'] > 0, 'The original noncontiguous pio cohort is missing')
    return dict(totals, boots=4, guest_executions=4, owned_getcwd_syscalls=0)


def run(args):
    output = Path(args.output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=file_identity(__file__),
        bounded_owned_pio_qualified=False, full_linux_acceptance='HOLD', native_object_count=103,
        original_101_retained=True, one_runtime_image_for_all_cases=True,
        complete_current_and_transport_verified=False, all_sources_tools_images_and_disks_reread=False,
        case_attempts=0, results=[], case_bindings=[], privileged_host_executions=0,
        **dict.fromkeys(FALSE_CLAIMS, False))
    def save():
        write_json(output / 'report.json', report)
    try:
        inputs = prerequisites(args.image_report, args.transport_report)
        report.update(image_report=inputs['image_report'], transport_report=inputs['transport_report'],
            observer_view=inputs['view'], pio_oracle_binding=inputs['pio_oracle_binding'],
            pio_ancestor_binding=inputs['pio_ancestor_binding'], complete_current_and_transport_verified=True)
        report['source_inputs'] = capture_inputs(output, inputs)
        report['tools'], report['qemu_binding'] = common.tool_records(args.qemu, args.qemu_binary)
        commands = []
        version = original.command(output, 'qemu-version', [args.qemu, '--version'], commands)
        require(b'10.0.13' in version, 'Qualified pio QEMU version differs')
        report.update(commands=commands, all_inputs_frozen_monotonic_ns=time.monotonic_ns()); save()
        for case in case_matrix():
            report['case_attempts'] += 1; save()
            try:
                result = _run_case(output / case['name'], case, args, inputs['view'],
                                           report['all_inputs_frozen_monotonic_ns'])
            except BaseException:
                path = output / case['name'] / 'report.json'
                if path.is_file():
                    report['failed_case'] = file_identity(path)
                raise
            report['results'].append(result)
            report['case_bindings'].append(check_case(output / case['name'], case, result, report,
                                                       inputs['view'], replay=False)); save()
        report.update(totals(report['results']))
        report['complete_active_context_tail_bytes_compared'] = sum(
            row['complete_active_context_tail_bytes_compared'] for row in report['case_bindings'])
        check_inputs(report, full=True); common.check_tools(report)
        require(len({row['runtime_image']['sha256'] for row in report['results']}) == 1,
                'Pio cases did not use a single current image')
        write_json(output / 'artifact-manifest.json', common.artifacts(output))
        report['artifact_manifest'] = file_identity(output / 'artifact-manifest.json')
        common.check_manifest(report)
        report.update(status='PASS', bounded_owned_pio_qualified=True,
                      all_sources_tools_images_and_disks_reread=True)
    except BaseException as error:
        report.update(status='FAIL', bounded_owned_pio_qualified=False, error=repr(error)); raise
    finally:
        save()
    return report


def verify_saved(path):
    path = Path(path).resolve(); raw = path.read_bytes(); report = read_json(raw)
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected completed current103 owned-pio qualification')
    require(path == Path(report['output']) / 'report.json' and str(Path(report['output']).resolve()) == report['output'],
            'Saved pio qualification path differs')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported saved pio qualification: ' + name)
    for name in ('bounded_owned_pio_qualified', 'original_101_retained', 'one_runtime_image_for_all_cases',
                 'complete_current_and_transport_verified', 'all_sources_tools_images_and_disks_reread'):
        require(report.get(name) is True, 'Missing saved pio condition: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Saved pio scope differs')
    integer(report.get('native_object_count'), 103, 'pio image object count')
    integer(report.get('case_attempts'), 4, 'pio case attempts')
    integer(report.get('complete_active_context_tail_bytes_compared'), 4 * 40960,
            'complete current103 PIO tail bytes')
    integer(report.get('privileged_host_executions'), 0, 'pio privileged host executions')
    same(report['validator'], file_identity(__file__), 'Pio qualification verifier changed')
    view = check_inputs(report, full=True); common.check_tools(report); common.check_manifest(report)
    require(len(report['results']) == len(report['case_bindings']) == 4, 'Saved pio case inventory differs')
    for case, result, saved in zip(case_matrix(), report['results'], report['case_bindings'], strict=True):
        output = Path(report['output']) / case['name']
        same(read_json((output / 'report.json').read_bytes()), result, 'Saved pio case report differs')
        observed = check_case(output, case, result, report, view, replay=True)
        same(dict(observed, original_oracle_replayed=False), saved, 'Saved pio launch/journal binding differs')
    for name, value in totals(report['results']).items():
        integer(report.get(name), value, name)
    check_inputs(report); common.check_tools(report); common.check_manifest(report)
    require(path.read_bytes() == raw, 'Pio report changed during saved replay')
    return dict(schema=SCHEMA + '.replay', status='PASS', report=common.receipt(path, raw),
        saved_guest_executions=4, new_guest_executions=0, new_compiler_invocations=0,
        unchanged_full_oracle_replays=4, bounded_owned_pio_qualified=True,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image-report', 'transport-report', 'qemu', 'qemu-binary', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    if args.verify_only is not None:
        require(all(getattr(args, name) is None for name in ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')),
                'Saved pio replay accepts no execution arguments')
        result = verify_saved(args.verify_only)
    else:
        names = ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')
        require(all(getattr(args, name) is not None for name in names),
                'Pio execution requires current image/transport reports, fixed QEMU and a fresh output')
        for name in names:
            setattr(args, name, getattr(args, name).resolve())
        report = run(args)
        result = dict(status=report['status'], report=file_identity(Path(report['output']) / 'report.json'),
            bounded_owned_pio_qualified=report['bounded_owned_pio_qualified'], boots=report['boots'],
            actual_syscalls=report['actual_syscalls'], positional_syscalls=report['positional_syscalls'],
            native_copied_bytes=report['native_copied_bytes'], full_linux_acceptance='HOLD')
    print(json.dumps(result, sort_keys=True)); return result
