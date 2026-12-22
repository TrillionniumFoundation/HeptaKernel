#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the original four owned-metadata or owned-path cases on an explicit current102 image.

The original program generator, case runner, frame dumper and independent
oracle remain unchanged. Complete current/transport verification precedes each
run; the retained and active metadata contracts are bound without a legacy report.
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
    raise SystemExit('Current102 owned-stat qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_getcwd_owned_current_runtime_support as common
import test_disk_init_owned_stat_runtime as original
import disk_init_owned_stat_runtime_support as oracle
import disk_init_usercopy_frame_build_support as old_caller
import disk_init_getcwd_owned_frame_build_support as active_caller
import userviews_contract
from hia_link_views_support import abi_records

support, current, transport = common.support, common.current, common.transport
_predictions, _observe = original.predictions, original.observe
_run_case, _program, _expected, _plan = original.run_case, oracle.user_program, oracle.expected, oracle.plan
require, same, integer = common.require, common.same, common.integer
read_json, read_receipt, file_identity = common.read_json, common.read_receipt, common.file_identity
sha, write_json = common.sha, common.write_json
SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-stat-qualification.v1'
ANCESTOR_SCHEMA = 'heptakernel.current102-stat-ancestor-binding.v1'
DIRECT_PROVIDERS = ('native_vfs_open_packet', 'native_vfs_newfstatat')
PROVIDER_SPECS = {
    'native_vfs_open_packet': ([6, 6, 7], 3, 14),
    'native_vfs_newfstatat': ([6, 7, 6], 1, 14),
}
PROVIDER_IMPORTS = {name: () for name in PROVIDER_SPECS}
PINS = {
    'tests/test_disk_init_owned_stat_runtime.py': 'de5b00cec02e784e5f955e9ead95938a74620edef2d775eda3ffd0ff53686950',
    'tests/disk_init_owned_stat_runtime_support.py': '1f3c8b9cd58f68dc23aa7e08d154f485b4525d0a997e62c513c8d23a1bda4768',
    'tests/disk_init_usercopy_runtime_support.py':
        '06f7d33b522690a7ae369cd30c9da5af81270b5cf5d2a4e523edc2c5d50ef969',
    'tests/test_x86_vfs_path_stat.py':
        '464a5224134757ff4983f0be4b10aa60ac60a8d42bc8aa94e9a4704759a1dd70',
    'tests/test_x86_vfs_newfstatat.py':
        '6cb42036a3770d1c3beba25fffb1574b633cce6f7a24fed30fea50b843469ae9',
}
FALSE_CLAIMS = common.FALSE_CLAIMS + (
    'general_usercopy_or_linux_compatibility_qualified',
    'supervisor_fault_recovery_qualified', 'scheduler_or_smp_qualified',
    'initial_six_frame_release_qualified', 'live_guest_memory_modified',
)
PROFILES = {'metadata': ('a', 'b'), 'owned-paths': ('c', 'd')}
TOTAL_FIELDS = (
    'actual_syscalls', 'completed_returns', 'metadata_calls', 'owned_stat_calls',
    'legacy_metadata_calls', 'successful_metadata_calls', 'stat_calls', 'lstat_calls',
    'newfstatat_calls', 'owned_pathname_calls', 'pathname_copied_bytes',
    'pathname_two_segment_transfers', 'pathname_noncontiguous_transfers',
    'pathname_short_captures', 'owned_pathname_successes', 'owned_pathname_legacy_outputs',
    'native_copied_bytes', 'actual_positive_transfers', 'partial_metadata_transfers',
    'zero_prefix_refusals', 'metadata_refusals', 'planner_refusals', 'two_segment_transfers',
    'noncontiguous_two_segment_transfers', 'errno_returns', 'complete_stat_record_bytes_compared',
    'complete_return_register_bytes_compared', 'exact_intermediate_snapshot_bytes',
    'complete_initial_user_frame_bytes_compared', 'complete_anonymous_physical_bytes_compared',
    'complete_vfs_context_bytes_compared', 'complete_private_request_bytes_compared',
    'complete_plan_bytes_compared', 'whole_vm_publication_bytes_compared',
)


def oracle_binding():
    ordinary = common.oracle_binding()
    sources = {}
    for name, expected in PINS.items():
        row = file_identity(ROOT / name)
        require(row['sha256'] == expected, 'Unchanged owned-stat oracle differs: ' + name)
        sources[name] = row
    require(original.support is support and original.oracle is oracle and
            oracle.support is support, 'Original owned-stat module identity differs')
    require(_predictions is original.predictions and _observe is original.observe and
            _run_case is original.run_case and _program is oracle.user_program and
            _expected is oracle.expected and _plan is oracle.plan,
            'Original owned-stat observer aliases differ')
    for owner, names in ((original, ('run_case', 'observe', 'predictions', 'frame_dumper')),
                         (oracle, ('user_program', 'expected', 'plan'))):
        for name in names:
            require(getattr(owner, name).__globals__ is vars(owner),
                    'Original owned-stat function globals differ: ' + name)
    for variant in ('a', 'b', 'c', 'd'):
        require(all((row['nr'] & 0xffffffff) != 79 for row in oracle.plan(variant)),
                'The original stat cohort unexpectedly contains getcwd')
    return dict(ordinary=ordinary, sources=sources, original_globals_mutated=False,
        original_case_runner='test_disk_init_owned_stat_runtime.run_case',
        original_oracle='test_disk_init_owned_stat_runtime.observe',
        original_program_generator='disk_init_owned_stat_runtime_support.user_program',
        owned_getcwd_syscalls=0)


def profile_variants(profile):
    require(type(profile) is str and profile in PROFILES, 'Unknown current102 stat profile')
    return PROFILES[profile]


def case_matrix(profile='metadata'):
    variants = profile_variants(profile)
    return [dict(name=board + '-' + variant, board=board, variant=variant, kind='positive',
                 ram_mib=64 if variant in ('a', 'c') else 32,
                 block_size=1024 if variant in ('a', 'c') else 4096,
                 module_bytes=0 if variant in ('a', 'c') else 1024)
            for board in ('pc', 'q35') for variant in variants]


def program_plan(variant):
    """Derive encoded pathname actions from the pinned semantic workload."""
    require(variant in ('a', 'b', 'c', 'd'), 'Unknown original stat workload')
    rows = [dict(row) for row in oracle.plan(variant)]
    names = []
    for row in rows:
        value = bytes.fromhex(row.get('path_hex', ''))
        if value:
            require(len(value) <= oracle.PATH_BYTES, 'Original pathname stimulus exceeds its slot')
            if value not in names:
                names.append(value)
            row['action'] |= len(value) << 40 | names.index(value) << 48
    return rows, b''.join(name.ljust(oracle.PATH_BYTES, b'\0') for name in names)


def stat_contract(records, name, kind, contract, calls):
    require(name in PROVIDER_SPECS, 'Unexpected metadata provider contract')
    found = [row for row in records if row.get('name') == name and row.get('kind') == kind]
    require(len(found) == 1, 'Expected one original metadata contract record: ' + name)
    row = found[0]; parameters, result, effects = PROVIDER_SPECS[name]
    same(row['parameters'], parameters, 'Metadata parameter contract differs: ' + name)
    for field, value in (('kind', kind), ('result', result), ('effects', effects),
                         ('register_words', 2 * len(parameters)), ('contract', contract), ('calls', calls)):
        integer(row[field], value, 'stat ' + name + ' ' + field)
    return row


def provider_contract(records, name):
    imports = PROVIDER_IMPORTS[name]
    require(len(records) == 1 + len(imports), 'Metadata provider record inventory differs: ' + name)
    require([r.get('name') for r in records if r.get('kind') == 2] == [name] and
            sorted(r.get('name') for r in records if r.get('kind') == 1) == sorted(imports),
            'Metadata provider exports/imports differ: ' + name)
    exported = stat_contract(records, name, 2, 1, 0)
    imported = {target: stat_contract(records, target, 1, 1, 1) for target in imports}
    return dict(export=exported, imports=imported)


def bound_text(path, expected_sha256, final, saved):
    """Reread and relocate one complete object against one actual final ELF."""
    path = Path(path)
    raw = path.read_bytes()
    require(sha(raw) == expected_sha256, 'Retained stat object bytes differ')
    parsed = current.current.object_elf(raw)
    text = parsed['sections']['.text']
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    require(exports, 'Stat object has no executable export')
    bases = set()
    for name, row in exports.items():
        target = final['symbols'][name]
        require(target['section'] == final['sections']['.text']['index'] and
                all(target[k] == row[k] for k in ('info', 'other', 'size')),
                'Stat export declaration differs')
        bases.add(target['value'] - row['value'])
    require(len(bases) == 1, 'Stat object text was split')
    address = bases.pop(); wanted = bytearray(text['data']); relocations = []; touched = set()
    for name, row in parsed['sections'].items():
        require(not row['size'] or row['type'] not in (4, 9) or name == '.rela.text',
                'Unexpected stat object relocation section')
    relocation = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
    require(relocation['size'] % 24 == 0, 'Stat relocation size differs')
    for offset in range(0, relocation['size'], 24):
        at, info, addend = struct.unpack_from('<QQq', relocation['data'], offset)
        require(info & 0xffffffff == 4 and addend == -4 and 1 <= at and at + 4 <= len(wanted)
                and wanted[at - 1] == 0xe8 and wanted[at:at + 4] == bytes(4),
                'Stat relocation is not an unresolved rel32 call')
        cells = set(range(at, at + 4))
        require(not touched & cells, 'Stat relocations overlap'); touched |= cells
        name = parsed['records'][info >> 32]['name']; symbol = final['symbols'][name]
        require(symbol['section'] == final['sections']['.text']['index'] and
                symbol['info'] == 18 and symbol['other'] == 0, 'Stat provider is not executable')
        displacement = symbol['value'] + addend - address - at
        require(-(1 << 31) <= displacement < 1 << 31, 'Stat displacement overflows')
        struct.pack_into('<i', wanted, at, displacement)
        relocations.append(dict(offset=at, target=name, address=symbol['value'], displacement=displacement))
    require(current.current.disk.block.section_bytes_at(final, address, len(wanted)) == wanted,
            'Complete linked stat object text differs')
    actual = dict(path=str(path), object_sha256=expected_sha256, text_base=address,
        text_bytes=len(wanted), original_text_sha256=sha(text['data']), loaded_text_sha256=sha(wanted),
        exports={name: final['symbols'][name]['value'] for name in exports}, relocations=relocations)
    for name, value in actual.items():
        same(saved[name], value, 'Saved complete stat text binding differs: ' + name)
    require(path.read_bytes() == raw, 'Stat object changed during readback')
    return actual


def ancestor_binding(image):
    """Bind both real callers and the complete two-provider metadata graph."""
    original_receipt = image['inputs']['original']
    ancestor = read_json(read_receipt(original_receipt))
    require(ancestor.get('schema') == current.current.SCHEMA and ancestor.get('status') == 'COMPILED',
            'Expected the real retained101 native ancestor')
    integer(ancestor['linked_object_count'], 101, 'retained native objects')
    integer(ancestor['preserved_vm_runtime_native']['linked_object_count'], 64, 'retained VM objects')
    paths, hashes = image['inventory']['object_paths'], image['inventory']['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 102, 'Current native inventory differs')
    same(paths[:101], ancestor['object_paths'], 'Retained stat ancestor object order differs')
    same(hashes[:101], ancestor['object_sha256'], 'Retained stat ancestor object bytes differ')
    old = ancestor['usercopy_frame']['native']
    require(old['path'] == paths[75] and old['object_sha256'] == hashes[75],
            'Retained owned-stat caller is outside the original slot')
    caller_contracts = {}
    for label, index, owner in (('retained', 75, old_caller), ('active', 101, active_caller)):
        raw = Path(paths[index]).read_bytes()
        require(sha(raw) == hashes[index], 'Owned-stat caller object changed')
        contract = userviews_contract.inspect_object(raw, imports=owner.IMPORTS, exports=owner.EXPORTS)
        if label == 'retained':
            same(contract, old['contract'], 'Retained caller contract differs')
        else:
            same(contract, image['executable_binding']['candidate_text']['contract'],
                 'Active caller contract differs')
        caller_contracts[label] = {name: stat_contract(contract['records'], name, 1, 4, 1)
                                   for name in DIRECT_PROVIDERS}
    preserved = image['executable_binding']['preserved_101_binding']
    integer(preserved['total_native_object_count'], 101, 'retained linked-image gate')
    ordinary_bindings = []
    for name in DIRECT_PROVIDERS:
        imported = [row for row in ancestor['ordinary_usercopy_import_bindings'] if row['name'] == name]
        require(len(imported) == 1, 'Missing original metadata provider binding: ' + name)
        parameters, result, effects = PROVIDER_SPECS[name]
        same(imported[0], dict(name=name, caller_contract=4, provider_contract=1,
             parameters=parameters, result=result, effects=effects), 'Ordinary stat binding differs: ' + name)
        ordinary_bindings.append(imported[0])
    saved_images = image['executable_binding']['images']
    require(len(saved_images) == 2 and all(len(row['native']) == 102 for row in saved_images),
            'Both complete current images are required')
    first = saved_images[0]['native']; provider_indices = {}; provider_contracts = {}
    for name in PROVIDER_SPECS:
        selected = [(index, row) for index, row in enumerate(first[:101]) if name in row['exports']]
        require(len(selected) == 1, 'Expected one retained metadata provider: ' + name)
        index, provider = selected[0]
        require(provider['path'] == paths[index] and provider['object_sha256'] == hashes[index],
                'Metadata provider is outside the retained inventory: ' + name)
        raw = Path(paths[index]).read_bytes()
        require(sha(raw) == hashes[index], 'Metadata provider object changed: ' + name)
        provider_contracts[name] = provider_contract(abi_records(Path(paths[index])), name)
        require(Path(paths[index]).read_bytes() == raw, 'Metadata provider changed during ABI readback')
        provider_indices[name] = index
    require(len(set(provider_indices.values())) == 2 and
            not {75, 101} & set(provider_indices.values()), 'Metadata provider object inventory is ambiguous')
    images = []
    for image_name, saved in zip(('linked', 'image'), saved_images, strict=True):
        final = current.current.image_elf(read_receipt(image[image_name]))
        integer(saved['bits'], 64 if image_name == 'linked' else 32, 'image bits')
        require(final['bits'] == saved['bits'], 'Image native binding differs')
        callers = {label: bound_text(paths[index], hashes[index], final, saved['native'][index])
                   for label, index in (('retained', 75), ('active', 101))}
        providers = {name: bound_text(paths[index], hashes[index], final, saved['native'][index])
                     for name, index in provider_indices.items()}
        for name in DIRECT_PROVIDERS:
            target = final['symbols'][name]['value']
            for label in ('retained', 'active'):
                calls = [row for row in callers[label]['relocations'] if row['target'] == name]
                require(len(calls) == 1 and all(row['address'] == target for row in calls),
                        'A caller does not bind the retained metadata call site: ' + name)
        for name, bound in providers.items():
            require(bound['exports'][name] == final['symbols'][name]['value'], 'Metadata provider address differs')
            require(len(bound['relocations']) == len(PROVIDER_IMPORTS[name]),
                    'Metadata provider relocation inventory differs: ' + name)
            for target in PROVIDER_IMPORTS[name]:
                calls = [row for row in bound['relocations'] if row['target'] == target]
                require(len(calls) == 1 and calls[0]['address'] == final['symbols'][target]['value'],
                        'Metadata provider dependency is not the retained target: ' + name + ' -> ' + target)
        images.append(dict(image=image[image_name], bits=final['bits'], callers=callers, providers=providers))
    same(images[0]['callers'], images[1]['callers'], 'ELF32 stat caller text binding differs')
    same(images[0]['providers'], images[1]['providers'], 'ELF32 metadata provider closure differs')
    return dict(schema=ANCESTOR_SCHEMA, original_native_report=original_receipt,
        original_native_objects=101, original_vm_objects=64, active_native_objects=102,
        caller_contracts=caller_contracts, provider_contracts=provider_contracts,
        ordinary_import_bindings=ordinary_bindings, provider_indices=provider_indices, images=images,
        complete_provider_closure=list(PROVIDER_SPECS),
        both_callers_bound_to_same_retained_providers=True, complete_object_bytes_reread=True,
        original_101_gate_required=True, legacy_runtime_report_created=False)


def prerequisites(image_path, transport_path):
    inputs = common.prerequisites(image_path, transport_path)
    inputs['stat_oracle_binding'] = oracle_binding()
    inputs['stat_ancestor_binding'] = ancestor_binding(inputs['image'])
    return inputs


def source_records(image, proof):
    rows = common.source_records(image, proof)
    paths = {Path(__file__).resolve(), ROOT / 'tests/test_disk_init_getcwd_owned_current_stat_runtime.py',
             ROOT / 'tests/test_disk_init_getcwd_owned_current_stat_runtime_support.py'}
    modules, seen = [original, oracle, old_caller, active_caller, userviews_contract], set()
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
        require(path.is_relative_to(ROOT) and not path.is_symlink(), 'Stat source is outside the repository')
        name = str(path.relative_to(ROOT)); row = file_identity(path)
        if name in rows:
            same(rows[name], row, 'Stat source identity collision')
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
    same(proof['image_report'], report['image_report'], 'Saved stat transport/image ancestry differs')
    same(common.observer_view(image, proof), report['observer_view'], 'Saved stat observer view differs')
    same(oracle_binding(), report['stat_oracle_binding'], 'Original stat oracle differs')
    same(ancestor_binding(image), report['stat_ancestor_binding'], 'Current stat ancestor binding differs')
    rows = source_records(image, proof)
    same(rows, report['source_inputs'], 'Complete stat source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json', 'transport-report.json'} | {'source/' + n for n in rows}
    found = set()
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'Stat input snapshot contains a symlink')
        if path.is_file():
            found.add(str(path.relative_to(root)))
    require(found == expected, 'Stat input snapshot inventory differs')
    for name, row in rows.items():
        require((root / 'source' / name).read_bytes() == read_receipt(row), 'Stat input snapshot changed')
    require((root / 'image-report.json').read_bytes() == image_raw and
            (root / 'transport-report.json').read_bytes() == proof_raw, 'Stat prerequisite snapshot changed')
    if full:
        verified = prerequisites(report['image_report']['path'], report['transport_report']['path'])
        for name in ('image_report', 'transport_report', 'stat_oracle_binding', 'stat_ancestor_binding'):
            same(verified[name], report[name], 'Recomputed stat prerequisite differs: ' + name)
        same(verified['view'], report['observer_view'], 'Recomputed stat observer view differs')
    require(read_receipt(report['image_report']) == image_raw and
            read_receipt(report['transport_report']) == proof_raw, 'Stat prerequisite changed during readback')
    return report['observer_view']


def launch_binding(output, case, machine, wrapper, image, fixture, module):
    output = Path(output); argv = machine['command']
    require(type(argv) is list and all(type(x) is str for x in argv), 'Stat QEMU argv is invalid')
    qmp = [value for value in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+', value)]
    require(len(qmp) == 1 and int(qmp[0].rsplit('=', 1)[1]) >= 3, 'Stat QMP descriptor differs')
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
    same(argv, expected, 'Actual stat QEMU argv differs')
    same(machine['image'], image, 'Stat machine image differs')
    require(machine['readonly_media'] is False, 'Original stat media policy differs')
    integer(machine['returncode'], 0, 'stat QEMU exit')
    integer(machine['timeout_seconds'], 300, 'stat QEMU timeout')
    require(machine['stopped_reason'] == 'user-owned-pause-loop' and
            machine['live_user_observed_at_cpl3'] is True, 'Stat machine observation boundary differs')
    return dict(complete_actual_argv_bound=True, image=image, board=case['board'], ram_mib=case['ram_mib'],
        argv_sha256=sha(json.dumps(argv, separators=(',', ':')).encode()), readonly_media=False,
        stopped_reason='user-owned-pause-loop')


def journal_binding(output, case, machine, view, fixture):
    """Bind all initial and independently predicted anonymous pages to QMP."""
    output = Path(output); journal = output / 'qmp.jsonl'
    records = [read_json(line) for line in journal.read_bytes().splitlines()]
    require(records and records[0]['kind'] == 'greeting', 'Missing stat QMP greeting')
    times = [row['monotonic_ns'] for row in records]
    require(all(type(n) is int for n in times) and times == sorted(times), 'Stat QMP time ordering differs')
    require(machine['started_monotonic_ns'] <= times[0] <= times[-1] <= machine['finished_monotonic_ns'],
            'Stat QMP journal is outside this execution')
    requests, replies = [], {}
    for row in records:
        require(row['kind'] in ('greeting', 'request', 'response'), 'Unknown stat QMP journal row')
        value = row['value']
        if row['kind'] == 'response' and 'id' in value:
            require(type(value['id']) is int and 1 <= value['id'] <= len(requests) and value['id'] not in replies,
                    'Stat QMP response is duplicated or precedes its request')
            require('return' in value and 'error' not in value, 'Stat QMP request did not succeed')
            replies[value['id']] = value['return']
        if row['kind'] != 'request':
            continue
        require(set(value) in ({'execute', 'id'}, {'execute', 'id', 'arguments'}), 'Stat QMP request fields differ')
        integer(value['id'], len(requests) + 1, 'stat QMP request sequence')
        execute = value['execute']
        require(execute in ('qmp_capabilities', 'human-monitor-command', 'stop', 'cont', 'query-status', 'quit'),
                'Stat QMP command is outside the read-only vocabulary')
        if execute == 'human-monitor-command':
            require(set(value['arguments']) == {'command-line'}, 'Stat HMP arguments differ')
            text = value['arguments']['command-line']
            require(text in ('info registers', 'info pic') or re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+', text) or
                    re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"', text),
                    'Stat HMP command is outside the read-only vocabulary')
        else:
            require('arguments' not in value, 'Unexpected stat QMP arguments')
        requests.append(value)
    require(requests and requests[0]['execute'] == 'qmp_capabilities' and requests[-1]['execute'] == 'quit' and
            set(replies) == set(range(1, len(requests) + 1)), 'Stat QMP request/response closure differs')
    stops = [row['id'] for row in requests if row['execute'] == 'stop']
    require(stops, 'Missing stat external stop'); last_stop = stops[-1]
    require(not any(row['execute'] == 'cont' and row['id'] > last_stop for row in requests),
            'Stat QEMU resumed after final observation stop')
    require(any(row['execute'] == 'query-status' and row['id'] > last_stop and
                type(replies[row['id']]) is dict and replies[row['id']].get('running') is False
                for row in requests), 'Missing stat stopped-state readback')
    for name, command, filename in (('cpu_registers_snapshot', 'info registers', 'cpu-registers.txt'),
                                    ('pic_registers_snapshot', 'info pic', 'pic-registers.txt')):
        row = machine[name]; require(row['path'] == str(output / filename), 'Stat CPU/PIC path differs')
        text = read_receipt(row).decode()
        require(any(r['execute'] == 'human-monitor-command' and r['arguments']['command-line'] == command and
                    r['id'] > last_stop and replies[r['id']] == text for r in requests), 'Stat CPU/PIC reply differs')
        if command == 'info registers':
            same(support.cpu_registers(text), machine['cpu'], 'Stat full CPU parse differs')
    symbols = view['physical_binding']['symbols']
    loader, initial, claimed, expected = _predictions(machine, symbols, fixture)
    initial_pages, anonymous_pages = claimed['physical_pages'], sorted(expected['vm'].contents)
    require(len(initial_pages) == len(set(initial_pages)) == 6, 'Stat initial frame prediction differs')
    require(all(type(p) is int and p >= 0 and p % 4096 == 0 for p in initial_pages + anonymous_pages) and
            not set(initial_pages) & set(anonymous_pages), 'Stat page predictions overlap or are unaligned')
    same(machine['user_memory_dump_prediction'], dict(physical_pages=initial_pages, bytes=24576,
        from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False),
        'Stat initial pages were not independently predicted')
    same(machine['owned_stat_page_prediction'], dict(initial_frames=initial_pages, anonymous_frames=anonymous_pages,
        actual_loader_rows=loader['rows'], actual_loader_modules=loader['modules'],
        original_metadata_sha256=sha(initial['metadata']), from_requests_and_independent_allocator=True,
        from_native_reply_or_page_tables=False, includes_freed_pages_with_retained_contents=True),
        'Stat anonymous frames were not independently predicted')
    geometry = {'low-memory': (0, 1048576),
        'kernel-memory': (symbols['__kernel_start'], symbols['__kernel_end'] - symbols['__kernel_start']),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'dma-reservation': (0x5df000, 0xb000), 'context-reservation': (0x5ef000, 0x2000),
        'snapshot-reservation': (0x7ff000, 0x402000)}
    geometry.update({'allocated-user-' + n: (p, 4096) for n, p in zip(support.USER_FRAME_NAMES, initial_pages, strict=True)})
    geometry.update({f'owned-stat-anonymous-{p:08x}': (p, 4096) for p in anonymous_pages})
    require(len(loader['modules']) == int(bool(case['module_bytes'])), 'Stat module inventory differs')
    if case['module_bytes']:
        # predictions() uses the unchanged PMM parser: (start, end) pairs,
        # rather than the separate support.handoff() display dictionaries.
        module = loader['modules'][0]
        require(type(module) is tuple and len(module) == 2 and
                all(type(value) is int for value in module) and
                0 <= module[0] < module[1] <= 0xffffffff, 'Stat module endpoint pair differs')
        first, last = module
        integer(last - first, case['module_bytes'], 'stat module bytes')
        geometry['module-0'] = (first, last - first)
    declared = machine['dumps']; require(set(declared) == set(geometry), 'Complete stat dump inventory differs')
    expected_commands = {}
    def bind_dump(name, row, pair, directory, final):
        require((row['address'], row['bytes']) == pair and row['file']['path'] == str(directory / (name + '.bin')),
                'Stat dump geometry or path differs: ' + name)
        integer(row['bytes'], len(read_receipt(row['file'])), 'stat dump bytes')
        text = f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
        require(text not in expected_commands, 'Duplicate stat dump request')
        expected_commands[text] = (row, final)
    for name, pair in geometry.items():
        bind_dump(name, declared[name], pair, output, True)
    early_dir = output / 'user-memory-prediction'; early = read_json((early_dir / 'prediction.json').read_bytes())
    same(early['physical_pages'], initial_pages, 'Early stat initial frame prediction differs')
    require(early['from_actual_loader_records_and_independent_allocator'] is True and
            early['from_native_claim_receipt'] is False and early['physical_frame_contents_used_for_prediction'] is False,
            'Early stat allocation prediction used native results')
    early_geometry = {'low-memory': (0, 1048576),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
    require(set(early['inputs']) == set(early_geometry), 'Stat early prediction input inventory differs')
    for name, pair in early_geometry.items():
        bind_dump(name, early['inputs'][name], pair, early_dir, False)
    observed = {}
    for request in requests:
        if request['execute'] != 'human-monitor-command':
            continue
        text = request['arguments']['command-line']
        if not text.startswith('pmemsave '):
            continue
        require(text in expected_commands and text not in observed, 'Unbound or duplicate stat memory dump')
        row, final = expected_commands[text]
        same(replies[request['id']], row['monitor_response'], 'Stat dump monitor response differs')
        require(not final or request['id'] > last_stop, 'Stat final dump precedes final stop')
        observed[text] = request['id']
    require(set(observed) == set(expected_commands), 'A stat dump lacks its QMP request')
    return dict(qmp_log=file_identity(journal), requests=len(requests), dump_requests=len(observed),
        anonymous_pages=len(anonymous_pages), initial_pages=6, complete_dump_request_response_binding=True,
        independent_anonymous_frame_prediction=True, guest_memory_or_register_writes=0)


def program_binding(output, program, case, frozen):
    output = Path(output); directory = output / 'program'
    require(program['path'] == str(directory / 'init.elf'), 'Stat program belongs to another case')
    raw = read_receipt({key: program[key] for key in ('path', 'bytes', 'sha256')})
    same(read_json((directory / 'program.json').read_bytes()), program, 'Saved stat program metadata differs')
    plan, pathname_bytes = program_plan(case['variant'])
    same(program['plan'], plan, 'Original stat syscall plan differs')
    integer(program['actual_syscall_goal'], len(plan), 'stat program call count')
    integer(program['frozen_monotonic_ns'], frozen, 'stat program freeze')
    integer(program['snapshot_record_bytes'], oracle.SNAPSHOT_BYTES, 'stat snapshot bytes')
    require(program['variant'] == case['variant'] and program['bad_magic'] is False and
            type(program['created_monotonic_ns']) is int and program['created_monotonic_ns'] > frozen,
            'Stat user program mode or freeze differs')
    integer(program['elf_kind'], 2, 'stat ELF kind')
    names = {'source': 'user.S', 'object': 'user.o', 'linked': 'user-linked.elf', 'syscall_plan': 'syscall-plan.bin', 'pathname_inputs': 'path-inputs.bin'}
    for name, filename in names.items():
        require(program[name]['path'] == str(directory / filename), 'Stat program input path differs')
        read_receipt(program[name])
    require(read_receipt(program['pathname_inputs']) == pathname_bytes, 'Stat binary pathname inputs differ')
    fields = ('nr', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9', 'action')
    require(read_receipt(program['syscall_plan']) == b''.join(support.words(*(row[n] for n in fields)) for row in plan),
            'Stat binary syscall plan differs')
    commands = common.json_value((directory / 'commands.json').read_bytes())
    same(commands, program['commands'], 'Stat user-program command journal differs')
    expected = [
        ('assemble-user', ['as', '--64', '-I', str(directory), '-o', str(directory / 'user.o'), str(directory / 'user.S')]),
        ('link-user', ['ld', '-nostdlib', '-z', 'noexecstack', '-Ttext=' + hex(program['entry']),
                       '--entry=_start', '-o', str(directory / 'user-linked.elf'), str(directory / 'user.o')]),
        ('disassemble-user', ['objdump', '-dr', str(directory / 'user-linked.elf')]),
    ]
    require(len(commands) == len(expected), 'Stat user-program command count differs')
    for row, (label, argv) in zip(commands, expected, strict=True):
        same(row['argv'], argv, 'Stat user-program actual argv differs'); integer(row['exit'], 0, 'user tool exit')
        for stream in ('stdout', 'stderr'):
            path = directory / (label + '.' + stream)
            require(row[stream] == str(path) and sha(path.read_bytes()) == row[stream + '_sha256'],
                    'Stat user-program tool output differs')
    return raw


def check_case(output, case, result, report, view, *, replay):
    output = Path(output)
    require(result.get('status') == 'PASS', 'Original stat case did not pass')
    same(result['case'], case, 'Stat case inventory differs')
    same(result['runtime_image'], view['executable']['image'], 'Stat case image differs')
    program, fixture, machine = result['program'], result['fixture'], result['machine']
    frozen = report['all_inputs_frozen_monotonic_ns']
    raw = program_binding(output, program, case, frozen)
    same(fixture['program'], program, 'Stat fixture/program metadata differ')
    require(fixture['image'] == str(output / 'disk/ext2.img'), 'Stat disk belongs to another case')
    same(read_json((output / 'disk/runtime-fixture.json').read_bytes()), fixture, 'Saved stat fixture differs')
    same(read_json((output / 'machine.json').read_bytes()), machine, 'Saved stat machine differs')
    integer(fixture['block_size'], case['block_size'], 'stat ext2 block size')
    require(fixture['missing_second'] is False and result['program_created_after_runtime_and_observer_freeze'] is True and
            result['disk_unchanged'] is True and result['external_qmp_quit'] is True and
            result['guest_memory_or_register_mutation'] is False, 'Original stat execution scope differs')
    require(machine['started_monotonic_ns'] > program['created_monotonic_ns'] and
            machine['finished_monotonic_ns'] >= machine['stopped_monotonic_ns'] >= machine['started_monotonic_ns'],
            'Stat machine predates its input freeze')
    disk = Path(fixture['image']).read_bytes()
    require(sha(disk) == fixture['image_sha256'] == result['disk_before_sha256'] == result['disk_after_sha256'],
            'Stat backing disk changed')
    integer(result['backing_disk_bytes_compared'], len(disk), 'stat backing disk bytes')
    module = None
    if case['module_bytes']:
        module = output / 'module.bin'
        require(result['module']['path'] == str(module), 'Stat module belongs to another case')
        integer(len(read_receipt(result['module'])), case['module_bytes'], 'stat boot module bytes')
    else:
        require(result['module'] is None, 'Unexpected stat boot module')
    launch = launch_binding(output, case, machine, report['tools']['qemu']['path'],
                            view['executable']['image'], fixture, module)
    journal = journal_binding(output, case, machine, view, fixture)
    observations = result['observations']
    same(read_json((output / 'observations.json').read_bytes()), observations, 'Saved stat observations differ')
    if replay:
        with tempfile.TemporaryDirectory(prefix='hepta-current102-stat-replay-') as name:
            destination = Path(name)
            for filename in ('debug.log', 'hardware.log'):
                (destination / filename).write_bytes((output / filename).read_bytes())
            observed = _observe(destination, view, fixture, machine, module)
            same(observed, observations, 'Unchanged complete stat oracle replay differs')
            for filename in ('expected-calls.json', 'expected-memory.json'):
                require((destination / filename).read_bytes() == (output / filename).read_bytes(),
                        'Stat independent replay output differs: ' + filename)
    check_observations(case, observations)
    require(raw == read_receipt({k: program[k] for k in ('path', 'bytes', 'sha256')}),
            'Stat program changed during readback')
    return dict(launch=launch, journal=journal, original_oracle_replayed=replay)


def check_observations(case, observations):
    require(observations.get('status') == 'PASS' and observations.get('full_linux_acceptance') == 'HOLD',
            'Stat observation status differs')
    plan = oracle.plan(case['variant'])
    calls = [row for row in plan if (row['nr'] & 0xffffffff) in (4, 6, 262)]
    def pathname(row):
        return row['rsi'] if (row['nr'] & 0xffffffff) == 262 else row['rdi']
    def output(row):
        return row['rdx'] if (row['nr'] & 0xffffffff) == 262 else row['rsi']
    owned = [row for row in calls if oracle.owned_path_start(pathname(row)) or
             not support.COPY <= output(row) < support.COPY + 4096]
    for name, value in (
        ('actual_syscalls', len(plan)), ('completed_returns', len(plan)),
        ('metadata_calls', len(calls)), ('owned_stat_calls', len(owned)),
        ('legacy_metadata_calls', len(calls) - len(owned)),
        ('stat_calls', sum((row['nr'] & 0xffffffff) == 4 for row in plan)),
        ('lstat_calls', sum((row['nr'] & 0xffffffff) == 6 for row in plan)),
        ('newfstatat_calls', sum((row['nr'] & 0xffffffff) == 262 for row in plan)),
        ('owned_pathname_calls', sum(oracle.owned_path_start(pathname(row)) for row in calls)),
        ('complete_return_register_bytes_compared', len(plan) * 160),
    ):
        integer(observations[name], value, 'fixed stat case ' + name)
    for name in (
        'original_integer_registers_preserved', 'legacy_copy_window_retained',
        'expected_physical_addresses_from_loader_and_requests', 'all_anonymous_pages_released',
        'initial_six_frames_retained', 'all_transferred_physical_pages_observed_in_full',
        'permission_failures_checked_before_data_access', 'stat_abi_from_independent_specification',
        'canonical_state_compared_at_final_observation', 'file_cursor_checked_via_seek_returns',
        'full_stat_required_for_zero_return', 'partial_prefix_retained_with_efault',
        'complete_metadata_packet_restore_checked', 'only_selected_legacy_output_record_changes',
        'complete_stage_snapshot_and_metadata_tail_checked', 'path_metadata_output_usercopy_qualified',
    ):
        require(observations[name] is True, 'Missing original stat observation: ' + name)
    require(observations['path_input_owned_usercopy_qualified'] is (case['variant'] in ('c', 'd')),
            'Owned pathname qualification does not match the selected workload')
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                 'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified'):
        require(observations[name] is False, 'Unsupported stat observation: ' + name)
    integer(observations['actual_supervisor_page_faults'], 0, 'stat guest page faults')
    for name in TOTAL_FIELDS:
        require(type(observations[name]) is int and observations[name] >= 0, 'Invalid stat total: ' + name)


def totals(results, profile='metadata'):
    variants = profile_variants(profile)
    require(len(results) == 4, 'The complete original four-case stat cohort is required')
    for case, result in zip(case_matrix(profile), results, strict=True):
        same(result['case'], case, 'Fixed stat case order differs')
        require(result['status'] == 'PASS', 'A fixed stat case failed')
        check_observations(case, result['observations'])
    totals = {name: sum(result['observations'][name] for result in results) for name in TOTAL_FIELDS}
    calls = 2 * sum(len(oracle.plan(variant)) for variant in variants)
    for name, value in dict(actual_syscalls=calls, completed_returns=calls,
                            complete_return_register_bytes_compared=160 * calls).items():
        integer(totals[name], value, 'complete original stat total ' + name)
    required = ('stat_calls', 'lstat_calls', 'newfstatat_calls', 'partial_metadata_transfers',
                'zero_prefix_refusals', 'metadata_refusals', 'planner_refusals',
                'noncontiguous_two_segment_transfers')
    if profile == 'owned-paths':
        required += ('owned_pathname_calls', 'pathname_copied_bytes', 'pathname_two_segment_transfers',
                     'pathname_noncontiguous_transfers', 'pathname_short_captures',
                     'owned_pathname_successes', 'owned_pathname_legacy_outputs')
    require(all(totals[name] > 0 for name in required), 'A required original stat coverage case is missing')
    return dict(totals, boots=4, guest_executions=4, owned_getcwd_syscalls=0)


def run(args):
    profile = getattr(args, 'profile', 'metadata')
    profile_variants(profile)
    output = Path(args.output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=file_identity(__file__),
        profile=profile, bounded_owned_pathname_qualified=False,
        bounded_owned_stat_qualified=False, full_linux_acceptance='HOLD', native_object_count=102,
        original_101_retained=True, one_runtime_image_for_all_cases=True,
        complete_current_and_transport_verified=False, all_sources_tools_images_and_disks_reread=False,
        case_attempts=0, results=[], case_bindings=[], privileged_host_executions=0,
        **dict.fromkeys(FALSE_CLAIMS, False))
    def save():
        write_json(output / 'report.json', report)
    try:
        inputs = prerequisites(args.image_report, args.transport_report)
        report.update(image_report=inputs['image_report'], transport_report=inputs['transport_report'],
            observer_view=inputs['view'], stat_oracle_binding=inputs['stat_oracle_binding'],
            stat_ancestor_binding=inputs['stat_ancestor_binding'], complete_current_and_transport_verified=True)
        report['source_inputs'] = capture_inputs(output, inputs)
        report['tools'], report['qemu_binding'] = common.tool_records(args.qemu, args.qemu_binary)
        commands = []
        version = original.command(output, 'qemu-version', [args.qemu, '--version'], commands)
        require(b'10.0.13' in version, 'Qualified stat QEMU version differs')
        report.update(commands=commands, all_inputs_frozen_monotonic_ns=time.monotonic_ns()); save()
        for case in case_matrix(profile):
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
        report.update(totals(report['results'], profile))
        check_inputs(report, full=True); common.check_tools(report)
        require(len({row['runtime_image']['sha256'] for row in report['results']}) == 1,
                'Stat cases did not use a single current image')
        write_json(output / 'artifact-manifest.json', common.artifacts(output))
        report['artifact_manifest'] = file_identity(output / 'artifact-manifest.json')
        common.check_manifest(report)
        report.update(status='PASS', bounded_owned_stat_qualified=True,
                      bounded_owned_pathname_qualified=(profile == 'owned-paths'),
                      all_sources_tools_images_and_disks_reread=True)
    except BaseException as error:
        report.update(status='FAIL', bounded_owned_stat_qualified=False,
                      bounded_owned_pathname_qualified=False, error=repr(error)); raise
    finally:
        save()
    return report


def verify_saved(path):
    path = Path(path).resolve(); raw = path.read_bytes(); report = read_json(raw)
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected completed current102 owned-stat qualification')
    require(path == Path(report['output']) / 'report.json' and str(Path(report['output']).resolve()) == report['output'],
            'Saved stat qualification path differs')
    profile = report.get('profile'); profile_variants(profile)
    require(report.get('bounded_owned_pathname_qualified') is (profile == 'owned-paths'),
            'Saved pathname qualification does not match its profile')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported saved stat qualification: ' + name)
    for name in ('bounded_owned_stat_qualified', 'original_101_retained', 'one_runtime_image_for_all_cases',
                 'complete_current_and_transport_verified', 'all_sources_tools_images_and_disks_reread'):
        require(report.get(name) is True, 'Missing saved stat condition: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Saved stat scope differs')
    integer(report.get('native_object_count'), 102, 'stat image object count')
    integer(report.get('case_attempts'), 4, 'stat case attempts')
    integer(report.get('privileged_host_executions'), 0, 'stat privileged host executions')
    same(report['validator'], file_identity(__file__), 'Stat qualification verifier changed')
    view = check_inputs(report, full=True); common.check_tools(report); common.check_manifest(report)
    require(len(report['results']) == len(report['case_bindings']) == 4, 'Saved stat case inventory differs')
    for case, result, saved in zip(case_matrix(profile), report['results'], report['case_bindings'], strict=True):
        output = Path(report['output']) / case['name']
        same(read_json((output / 'report.json').read_bytes()), result, 'Saved stat case report differs')
        observed = check_case(output, case, result, report, view, replay=True)
        same(dict(observed, original_oracle_replayed=False), saved, 'Saved stat launch/journal binding differs')
    for name, value in totals(report['results'], profile).items():
        integer(report.get(name), value, name)
    check_inputs(report); common.check_tools(report); common.check_manifest(report)
    require(path.read_bytes() == raw, 'Stat report changed during saved replay')
    return dict(schema=SCHEMA + '.replay', status='PASS', report=common.receipt(path, raw),
        saved_guest_executions=4, new_guest_executions=0, new_compiler_invocations=0,
        unchanged_full_oracle_replays=4, bounded_owned_stat_qualified=True,
        profile=profile, bounded_owned_pathname_qualified=(profile == 'owned-paths'),
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image-report', 'transport-report', 'qemu', 'qemu-binary', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--profile', choices=tuple(PROFILES),
                        help='metadata: original a/b outputs; owned-paths: original c/d pathname inputs')
    args = parser.parse_args(argv)
    if args.verify_only is not None:
        require(all(getattr(args, name) is None for name in ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output', 'profile')),
                'Saved stat replay accepts no execution arguments')
        result = verify_saved(args.verify_only)
    else:
        args.profile = 'metadata' if args.profile is None else args.profile
        names = ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')
        require(all(getattr(args, name) is not None for name in names),
                'Stat execution requires current image/transport reports, fixed QEMU and a fresh output')
        for name in names:
            setattr(args, name, getattr(args, name).resolve())
        report = run(args)
        result = dict(status=report['status'], report=file_identity(Path(report['output']) / 'report.json'),
            bounded_owned_stat_qualified=report['bounded_owned_stat_qualified'], boots=report['boots'],
            actual_syscalls=report['actual_syscalls'], metadata_calls=report['metadata_calls'],
            profile=report['profile'], bounded_owned_pathname_qualified=report['bounded_owned_pathname_qualified'],
            native_copied_bytes=report['native_copied_bytes'], full_linux_acceptance='HOLD')
    print(json.dumps(result, sort_keys=True)); return result
