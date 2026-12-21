#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the original four owned-fstat cases on an explicit current102 image.

The original program generator, case runner, frame dumper and independent
oracle remain unchanged. Complete current/transport verification precedes each
run; the retained and active fstat contracts are bound without a legacy report.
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
    raise SystemExit('Current102 owned-fstat qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_getcwd_owned_current_runtime_support as common
import test_disk_init_owned_fstat_runtime as original
import disk_init_owned_fstat_runtime_support as oracle
import disk_init_usercopy_frame_build_support as old_caller
import disk_init_getcwd_owned_frame_build_support as active_caller
import userviews_contract
from hia_link_views_support import abi_records

support, current, transport = common.support, common.current, common.transport
_predictions, _observe = original.predictions, original.observe
require, same, integer = common.require, common.same, common.integer
read_json, read_receipt, file_identity = common.read_json, common.read_receipt, common.file_identity
sha, write_json = common.sha, common.write_json
SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-fstat-qualification.v1'
ANCESTOR_SCHEMA = 'heptakernel.current102-fstat-ancestor-binding.v1'
FSTAT = 'native_vfs_fstat'
PINS = {
    'tests/test_disk_init_owned_fstat_runtime.py':
        '6b5cdb389aba8ef7965f59b8adc62e6c3417c0f04bbf25d812f99d676502e42a',
    'tests/disk_init_owned_fstat_runtime_support.py':
        '200a99e7b1a0e3a5b0d8f0f867258b90fbe042899a342963cf61aafeea71995f',
    'tests/disk_init_usercopy_runtime_support.py':
        '06f7d33b522690a7ae369cd30c9da5af81270b5cf5d2a4e523edc2c5d50ef969',
    'tests/disk_init_fstat_support.py':
        '2cfe6c9f4a07e37d2114f0517e097872a6254133fb05567f73f6a21413ae4984',
    'tests/test_x86_vfs_fstat.py':
        'f4aa58e719a8316c0b02ec5341daa9654e6db7a1cdc1592fffd7fe21d5a521b7',
}
FALSE_CLAIMS = common.FALSE_CLAIMS + (
    'general_usercopy_or_linux_compatibility_qualified', 'path_metadata_usercopy_qualified',
    'supervisor_fault_recovery_qualified', 'scheduler_or_smp_qualified',
    'initial_six_frame_release_qualified', 'live_guest_memory_modified',
)
TOTAL_FIELDS = (
    'actual_syscalls', 'completed_returns', 'fstat_calls', 'owned_fstat_calls',
    'legacy_fstat_calls', 'successful_fstat_calls', 'native_copied_bytes',
    'actual_positive_transfers', 'partial_fstat_transfers', 'zero_prefix_refusals',
    'metadata_refusals', 'planner_refusals', 'two_segment_transfers',
    'noncontiguous_two_segment_transfers', 'errno_returns',
    'complete_stat_record_bytes_compared', 'complete_return_register_bytes_compared',
    'exact_intermediate_snapshot_bytes', 'complete_initial_user_frame_bytes_compared',
    'complete_anonymous_physical_bytes_compared', 'complete_vfs_context_bytes_compared',
    'complete_private_request_bytes_compared', 'complete_plan_bytes_compared',
    'whole_vm_publication_bytes_compared',
)


def oracle_binding():
    ordinary = common.oracle_binding()
    sources = {}
    for name, expected in PINS.items():
        row = file_identity(ROOT / name)
        require(row['sha256'] == expected, 'Unchanged owned-fstat oracle differs: ' + name)
        sources[name] = row
    require(original.support is support and original.oracle is oracle and
            oracle.support is support, 'Original owned-fstat module identity differs')
    require(_predictions is original.predictions and _observe is original.observe,
            'Original owned-fstat observer aliases differ')
    for owner, names in ((original, ('run_case', 'observe', 'predictions', 'frame_dumper')),
                         (oracle, ('user_program', 'expected', 'plan'))):
        for name in names:
            require(getattr(owner, name).__globals__ is vars(owner),
                    'Original owned-fstat function globals differ: ' + name)
    for variant in ('a', 'b'):
        require(all((row['nr'] & 0xffffffff) != 79 for row in oracle.plan(variant)),
                'The original fstat cohort unexpectedly contains getcwd')
    return dict(ordinary=ordinary, sources=sources, original_globals_mutated=False,
        original_case_runner='test_disk_init_owned_fstat_runtime.run_case',
        original_oracle='test_disk_init_owned_fstat_runtime.observe',
        original_program_generator='disk_init_owned_fstat_runtime_support.user_program',
        owned_getcwd_syscalls=0)


def case_matrix():
    return [dict(name=board + '-' + variant, board=board, variant=variant, kind='positive',
                 ram_mib=64 if variant == 'a' else 32,
                 block_size=1024 if variant == 'a' else 4096,
                 module_bytes=0 if variant == 'a' else 1024)
            for board in ('pc', 'q35') for variant in ('a', 'b')]


def fstat_contract(records, kind, contract):
    found = [row for row in records if row.get('name') == FSTAT and row.get('kind') == kind]
    require(len(found) == 1, 'Expected one original fstat contract record')
    row = found[0]
    same(row['parameters'], [6, 7, 6], 'Owned-fstat parameter contract differs')
    for name, value in (('result', 1), ('effects', 14), ('register_words', 6), ('contract', contract)):
        integer(row[name], value, 'fstat ' + name)
    if kind == 1:
        integer(row['calls'], 1, 'fstat call sites')
    return row


def bound_text(path, expected_sha256, final, saved):
    """Reread and relocate one complete object against one actual final ELF."""
    path = Path(path)
    raw = path.read_bytes()
    require(sha(raw) == expected_sha256, 'Retained fstat object bytes differ')
    parsed = current.current.object_elf(raw)
    text = parsed['sections']['.text']
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    require(exports, 'Fstat object has no executable export')
    bases = set()
    for name, row in exports.items():
        target = final['symbols'][name]
        require(target['section'] == final['sections']['.text']['index'] and
                all(target[k] == row[k] for k in ('info', 'other', 'size')),
                'Fstat export declaration differs')
        bases.add(target['value'] - row['value'])
    require(len(bases) == 1, 'Fstat object text was split')
    address = bases.pop(); wanted = bytearray(text['data']); relocations = []; touched = set()
    for name, row in parsed['sections'].items():
        require(not row['size'] or row['type'] not in (4, 9) or name == '.rela.text',
                'Unexpected fstat object relocation section')
    relocation = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
    require(relocation['size'] % 24 == 0, 'Fstat relocation size differs')
    for offset in range(0, relocation['size'], 24):
        at, info, addend = struct.unpack_from('<QQq', relocation['data'], offset)
        require(info & 0xffffffff == 4 and addend == -4 and 1 <= at and at + 4 <= len(wanted)
                and wanted[at - 1] == 0xe8 and wanted[at:at + 4] == bytes(4),
                'Fstat relocation is not an unresolved rel32 call')
        cells = set(range(at, at + 4))
        require(not touched & cells, 'Fstat relocations overlap'); touched |= cells
        name = parsed['records'][info >> 32]['name']; symbol = final['symbols'][name]
        require(symbol['section'] == final['sections']['.text']['index'] and
                symbol['info'] == 18 and symbol['other'] == 0, 'Fstat provider is not executable')
        displacement = symbol['value'] + addend - address - at
        require(-(1 << 31) <= displacement < 1 << 31, 'Fstat displacement overflows')
        struct.pack_into('<i', wanted, at, displacement)
        relocations.append(dict(offset=at, target=name, address=symbol['value'], displacement=displacement))
    require(current.current.disk.block.section_bytes_at(final, address, len(wanted)) == wanted,
            'Complete linked fstat object text differs')
    actual = dict(path=str(path), object_sha256=expected_sha256, text_base=address,
        text_bytes=len(wanted), original_text_sha256=sha(text['data']), loaded_text_sha256=sha(wanted),
        exports={name: final['symbols'][name]['value'] for name in exports}, relocations=relocations)
    for name, value in actual.items():
        same(saved[name], value, 'Saved complete fstat text binding differs: ' + name)
    require(path.read_bytes() == raw, 'Fstat object changed during readback')
    return actual


def ancestor_binding(image):
    """Bind real ancestor receipts and both callers to the current provider."""
    original_receipt = image['inputs']['original']
    ancestor = read_json(read_receipt(original_receipt))
    require(ancestor.get('schema') == current.current.SCHEMA and ancestor.get('status') == 'COMPILED',
            'Expected the real retained101 native ancestor')
    integer(ancestor['linked_object_count'], 101, 'retained native objects')
    integer(ancestor['preserved_vm_runtime_native']['linked_object_count'], 64, 'retained VM objects')
    paths, hashes = image['inventory']['object_paths'], image['inventory']['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 102, 'Current native inventory differs')
    same(paths[:101], ancestor['object_paths'], 'Retained fstat ancestor object order differs')
    same(hashes[:101], ancestor['object_sha256'], 'Retained fstat ancestor object bytes differ')
    old = ancestor['usercopy_frame']['native']
    require(old['path'] == paths[75] and old['object_sha256'] == hashes[75],
            'Retained owned-fstat caller is outside the original slot')
    caller_records = {}
    for label, index, owner in (('retained', 75, old_caller), ('active', 101, active_caller)):
        raw = Path(paths[index]).read_bytes()
        require(sha(raw) == hashes[index], 'Owned-fstat caller object changed')
        contract = userviews_contract.inspect_object(raw, imports=owner.IMPORTS, exports=owner.EXPORTS)
        if label == 'retained':
            same(contract, old['contract'], 'Retained caller contract differs')
        else:
            same(contract, image['executable_binding']['candidate_text']['contract'],
                 'Active caller contract differs')
        caller_records[label] = fstat_contract(contract['records'], 1, 4)
    preserved = image['executable_binding']['preserved_101_binding']
    require(preserved['total_native_object_count'] == 101, 'Retained linked-image gate differs')
    imported = [row for row in ancestor['ordinary_usercopy_import_bindings'] if row['name'] == FSTAT]
    require(len(imported) == 1, 'Missing original ordinary fstat provider binding')
    same(imported[0], dict(name=FSTAT, caller_contract=4, provider_contract=1,
                          parameters=[6, 7, 6], result=1, effects=14), 'Ordinary fstat binding differs')
    first = image['executable_binding']['images'][0]['native']
    providers = [(index, row) for index, row in enumerate(first[:101]) if FSTAT in row['exports']]
    require(len(providers) == 1, 'Expected one retained native fstat provider')
    provider_index, provider = providers[0]
    require(provider['path'] == paths[provider_index] and provider['object_sha256'] == hashes[provider_index],
            'Fstat provider object is outside the retained inventory')
    provider_contract = fstat_contract(abi_records(Path(provider['path'])), 2, 1)
    images = []
    require(len(image['executable_binding']['images']) == 2, 'Both images are required')
    for name, saved in zip(('linked', 'image'), image['executable_binding']['images'], strict=True):
        final = current.current.image_elf(read_receipt(image[name]))
        integer(saved['bits'], 64 if name == 'linked' else 32, 'image bits')
        require(final['bits'] == saved['bits'] and len(saved['native']) == 102, 'Image native binding differs')
        rows = {}
        for label, index in (('retained', 75), ('active', 101), ('provider', provider_index)):
            rows[label] = bound_text(paths[index], hashes[index], final, saved['native'][index])
        target = final['symbols'][FSTAT]['value']
        for label in ('retained', 'active'):
            calls = [row for row in rows[label]['relocations'] if row['target'] == FSTAT]
            require(len(calls) == 1 and calls[0]['address'] == target,
                    'A caller does not bind the exact retained fstat provider')
        require(rows['provider']['exports'][FSTAT] == target, 'Fstat provider address differs')
        images.append(dict(image=image[name], bits=final['bits'], objects=rows))
    same(images[0]['objects'], images[1]['objects'], 'ELF32 fstat text/provider binding differs')
    return dict(schema=ANCESTOR_SCHEMA, original_native_report=original_receipt,
        original_native_objects=101, original_vm_objects=64, active_native_objects=102,
        caller_contracts=caller_records, provider_contract=provider_contract,
        ordinary_import_binding=imported[0], provider_index=provider_index, images=images,
        both_callers_bound_to_same_retained_provider=True, complete_object_bytes_reread=True,
        original_101_gate_required=True, legacy_runtime_report_created=False)


def prerequisites(image_path, transport_path):
    inputs = common.prerequisites(image_path, transport_path)
    inputs['fstat_oracle_binding'] = oracle_binding()
    inputs['fstat_ancestor_binding'] = ancestor_binding(inputs['image'])
    return inputs


def source_records(image, proof):
    rows = common.source_records(image, proof)
    paths = {Path(__file__).resolve(), ROOT / 'tests/test_disk_init_getcwd_owned_current_fstat_runtime.py',
             ROOT / 'tests/test_disk_init_getcwd_owned_current_fstat_runtime_support.py'}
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
        require(path.is_relative_to(ROOT) and not path.is_symlink(), 'Fstat source is outside the repository')
        name = str(path.relative_to(ROOT)); row = file_identity(path)
        if name in rows:
            same(rows[name], row, 'Fstat source identity collision')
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
    same(proof['image_report'], report['image_report'], 'Saved fstat transport/image ancestry differs')
    same(common.observer_view(image, proof), report['observer_view'], 'Saved fstat observer view differs')
    same(oracle_binding(), report['fstat_oracle_binding'], 'Original fstat oracle differs')
    same(ancestor_binding(image), report['fstat_ancestor_binding'], 'Current fstat ancestor binding differs')
    rows = source_records(image, proof)
    same(rows, report['source_inputs'], 'Complete fstat source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json', 'transport-report.json'} | {'source/' + n for n in rows}
    found = set()
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'Fstat input snapshot contains a symlink')
        if path.is_file():
            found.add(str(path.relative_to(root)))
    require(found == expected, 'Fstat input snapshot inventory differs')
    for name, row in rows.items():
        require((root / 'source' / name).read_bytes() == read_receipt(row), 'Fstat input snapshot changed')
    require((root / 'image-report.json').read_bytes() == image_raw and
            (root / 'transport-report.json').read_bytes() == proof_raw, 'Fstat prerequisite snapshot changed')
    if full:
        verified = prerequisites(report['image_report']['path'], report['transport_report']['path'])
        for name in ('image_report', 'transport_report', 'fstat_oracle_binding', 'fstat_ancestor_binding'):
            same(verified[name], report[name], 'Recomputed fstat prerequisite differs: ' + name)
        same(verified['view'], report['observer_view'], 'Recomputed fstat observer view differs')
    require(read_receipt(report['image_report']) == image_raw and
            read_receipt(report['transport_report']) == proof_raw, 'Fstat prerequisite changed during readback')
    return report['observer_view']


def launch_binding(output, case, machine, wrapper, image, fixture, module):
    output = Path(output); argv = machine['command']
    require(type(argv) is list and all(type(x) is str for x in argv), 'Fstat QEMU argv is invalid')
    qmp = [value for value in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+', value)]
    require(len(qmp) == 1 and int(qmp[0].rsplit('=', 1)[1]) >= 3, 'Fstat QMP descriptor differs')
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
    same(argv, expected, 'Actual fstat QEMU argv differs')
    same(machine['image'], image, 'Fstat machine image differs')
    require(machine['readonly_media'] is False, 'Original fstat media policy differs')
    integer(machine['returncode'], 0, 'fstat QEMU exit')
    integer(machine['timeout_seconds'], 300, 'fstat QEMU timeout')
    require(machine['stopped_reason'] == 'user-owned-pause-loop' and
            machine['live_user_observed_at_cpl3'] is True, 'Fstat machine observation boundary differs')
    return dict(complete_actual_argv_bound=True, image=image, board=case['board'], ram_mib=case['ram_mib'],
        argv_sha256=sha(json.dumps(argv, separators=(',', ':')).encode()), readonly_media=False,
        stopped_reason='user-owned-pause-loop')


def journal_binding(output, case, machine, view, fixture):
    """Bind all initial and independently predicted anonymous pages to QMP."""
    output = Path(output); journal = output / 'qmp.jsonl'
    records = [read_json(line) for line in journal.read_bytes().splitlines()]
    require(records and records[0]['kind'] == 'greeting', 'Missing fstat QMP greeting')
    times = [row['monotonic_ns'] for row in records]
    require(all(type(n) is int for n in times) and times == sorted(times), 'Fstat QMP time ordering differs')
    require(machine['started_monotonic_ns'] <= times[0] <= times[-1] <= machine['finished_monotonic_ns'],
            'Fstat QMP journal is outside this execution')
    requests, replies = [], {}
    for row in records:
        require(row['kind'] in ('greeting', 'request', 'response'), 'Unknown fstat QMP journal row')
        value = row['value']
        if row['kind'] == 'response' and 'id' in value:
            require(type(value['id']) is int and 1 <= value['id'] <= len(requests) and value['id'] not in replies,
                    'Fstat QMP response is duplicated or precedes its request')
            require('return' in value and 'error' not in value, 'Fstat QMP request did not succeed')
            replies[value['id']] = value['return']
        if row['kind'] != 'request':
            continue
        require(set(value) in ({'execute', 'id'}, {'execute', 'id', 'arguments'}), 'Fstat QMP request fields differ')
        integer(value['id'], len(requests) + 1, 'fstat QMP request sequence')
        execute = value['execute']
        require(execute in ('qmp_capabilities', 'human-monitor-command', 'stop', 'cont', 'query-status', 'quit'),
                'Fstat QMP command is outside the read-only vocabulary')
        if execute == 'human-monitor-command':
            require(set(value['arguments']) == {'command-line'}, 'Fstat HMP arguments differ')
            text = value['arguments']['command-line']
            require(text in ('info registers', 'info pic') or re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+', text) or
                    re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"', text),
                    'Fstat HMP command is outside the read-only vocabulary')
        else:
            require('arguments' not in value, 'Unexpected fstat QMP arguments')
        requests.append(value)
    require(requests and requests[0]['execute'] == 'qmp_capabilities' and requests[-1]['execute'] == 'quit' and
            set(replies) == set(range(1, len(requests) + 1)), 'Fstat QMP request/response closure differs')
    stops = [row['id'] for row in requests if row['execute'] == 'stop']
    require(stops, 'Missing fstat external stop'); last_stop = stops[-1]
    require(not any(row['execute'] == 'cont' and row['id'] > last_stop for row in requests),
            'Fstat QEMU resumed after final observation stop')
    require(any(row['execute'] == 'query-status' and row['id'] > last_stop and
                type(replies[row['id']]) is dict and replies[row['id']].get('running') is False
                for row in requests), 'Missing fstat stopped-state readback')
    for name, command, filename in (('cpu_registers_snapshot', 'info registers', 'cpu-registers.txt'),
                                    ('pic_registers_snapshot', 'info pic', 'pic-registers.txt')):
        row = machine[name]; require(row['path'] == str(output / filename), 'Fstat CPU/PIC path differs')
        text = read_receipt(row).decode()
        require(any(r['execute'] == 'human-monitor-command' and r['arguments']['command-line'] == command and
                    r['id'] > last_stop and replies[r['id']] == text for r in requests), 'Fstat CPU/PIC reply differs')
        if command == 'info registers':
            same(support.cpu_registers(text), machine['cpu'], 'Fstat full CPU parse differs')
    symbols = view['physical_binding']['symbols']
    loader, initial, claimed, expected = _predictions(machine, symbols, fixture)
    initial_pages, anonymous_pages = claimed['physical_pages'], sorted(expected['vm'].contents)
    require(len(initial_pages) == len(set(initial_pages)) == 6, 'Fstat initial frame prediction differs')
    require(all(type(p) is int and p >= 0 and p % 4096 == 0 for p in initial_pages + anonymous_pages) and
            not set(initial_pages) & set(anonymous_pages), 'Fstat page predictions overlap or are unaligned')
    same(machine['user_memory_dump_prediction'], dict(physical_pages=initial_pages, bytes=24576,
        from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False),
        'Fstat initial pages were not independently predicted')
    same(machine['owned_fstat_page_prediction'], dict(initial_frames=initial_pages, anonymous_frames=anonymous_pages,
        actual_loader_rows=loader['rows'], actual_loader_modules=loader['modules'],
        original_metadata_sha256=sha(initial['metadata']), from_requests_and_independent_allocator=True,
        from_native_reply_or_page_tables=False, includes_freed_pages_with_retained_contents=True),
        'Fstat anonymous frames were not independently predicted')
    geometry = {'low-memory': (0, 1048576),
        'kernel-memory': (symbols['__kernel_start'], symbols['__kernel_end'] - symbols['__kernel_start']),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'dma-reservation': (0x5df000, 0xb000), 'context-reservation': (0x5ef000, 0x2000),
        'snapshot-reservation': (0x7ff000, 0x402000)}
    geometry.update({'allocated-user-' + n: (p, 4096) for n, p in zip(support.USER_FRAME_NAMES, initial_pages, strict=True)})
    geometry.update({f'owned-fstat-anonymous-{p:08x}': (p, 4096) for p in anonymous_pages})
    require(len(loader['modules']) == int(bool(case['module_bytes'])), 'Fstat module inventory differs')
    if case['module_bytes']:
        # predictions() uses the unchanged PMM parser: (start, end) pairs,
        # rather than the separate support.handoff() display dictionaries.
        module = loader['modules'][0]
        require(type(module) is tuple and len(module) == 2 and
                all(type(value) is int for value in module) and
                0 <= module[0] < module[1] <= 0xffffffff, 'Fstat module endpoint pair differs')
        first, last = module
        integer(last - first, case['module_bytes'], 'fstat module bytes')
        geometry['module-0'] = (first, last - first)
    declared = machine['dumps']; require(set(declared) == set(geometry), 'Complete fstat dump inventory differs')
    expected_commands = {}
    def bind_dump(name, row, pair, directory, final):
        require((row['address'], row['bytes']) == pair and row['file']['path'] == str(directory / (name + '.bin')),
                'Fstat dump geometry or path differs: ' + name)
        integer(row['bytes'], len(read_receipt(row['file'])), 'fstat dump bytes')
        text = f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
        require(text not in expected_commands, 'Duplicate fstat dump request')
        expected_commands[text] = (row, final)
    for name, pair in geometry.items():
        bind_dump(name, declared[name], pair, output, True)
    early_dir = output / 'user-memory-prediction'; early = read_json((early_dir / 'prediction.json').read_bytes())
    same(early['physical_pages'], initial_pages, 'Early fstat initial frame prediction differs')
    require(early['from_actual_loader_records_and_independent_allocator'] is True and
            early['from_native_claim_receipt'] is False and early['physical_frame_contents_used_for_prediction'] is False,
            'Early fstat allocation prediction used native results')
    early_geometry = {'low-memory': (0, 1048576),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
    require(set(early['inputs']) == set(early_geometry), 'Fstat early prediction input inventory differs')
    for name, pair in early_geometry.items():
        bind_dump(name, early['inputs'][name], pair, early_dir, False)
    observed = {}
    for request in requests:
        if request['execute'] != 'human-monitor-command':
            continue
        text = request['arguments']['command-line']
        if not text.startswith('pmemsave '):
            continue
        require(text in expected_commands and text not in observed, 'Unbound or duplicate fstat memory dump')
        row, final = expected_commands[text]
        same(replies[request['id']], row['monitor_response'], 'Fstat dump monitor response differs')
        require(not final or request['id'] > last_stop, 'Fstat final dump precedes final stop')
        observed[text] = request['id']
    require(set(observed) == set(expected_commands), 'A fstat dump lacks its QMP request')
    return dict(qmp_log=file_identity(journal), requests=len(requests), dump_requests=len(observed),
        anonymous_pages=len(anonymous_pages), initial_pages=6, complete_dump_request_response_binding=True,
        independent_anonymous_frame_prediction=True, guest_memory_or_register_writes=0)


def program_binding(output, program, case, frozen):
    output = Path(output); directory = output / 'program'
    require(program['path'] == str(directory / 'init.elf'), 'Fstat program belongs to another case')
    raw = read_receipt({key: program[key] for key in ('path', 'bytes', 'sha256')})
    same(read_json((directory / 'program.json').read_bytes()), program, 'Saved fstat program metadata differs')
    plan = oracle.plan(case['variant']); same(program['plan'], plan, 'Original fstat syscall plan differs')
    integer(program['actual_syscall_goal'], len(plan), 'fstat program call count')
    integer(program['frozen_monotonic_ns'], frozen, 'fstat program freeze')
    integer(program['snapshot_record_bytes'], oracle.SNAPSHOT_BYTES, 'fstat snapshot bytes')
    require(program['variant'] == case['variant'] and program['bad_magic'] is False and
            type(program['created_monotonic_ns']) is int and program['created_monotonic_ns'] > frozen,
            'Fstat user program mode or freeze differs')
    integer(program['elf_kind'], 2, 'fstat ELF kind')
    names = {'source': 'user.S', 'object': 'user.o', 'linked': 'user-linked.elf', 'syscall_plan': 'syscall-plan.bin'}
    for name, filename in names.items():
        require(program[name]['path'] == str(directory / filename), 'Fstat program input path differs')
        read_receipt(program[name])
    fields = ('nr', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9', 'action')
    require(read_receipt(program['syscall_plan']) == b''.join(support.words(*(row[n] for n in fields)) for row in plan),
            'Fstat binary syscall plan differs')
    commands = common.json_value((directory / 'commands.json').read_bytes())
    same(commands, program['commands'], 'Fstat user-program command journal differs')
    expected = [
        ('assemble-user', ['as', '--64', '-I', str(directory), '-o', str(directory / 'user.o'), str(directory / 'user.S')]),
        ('link-user', ['ld', '-nostdlib', '-z', 'noexecstack', '-Ttext=' + hex(program['entry']),
                       '--entry=_start', '-o', str(directory / 'user-linked.elf'), str(directory / 'user.o')]),
        ('disassemble-user', ['objdump', '-dr', str(directory / 'user-linked.elf')]),
    ]
    require(len(commands) == len(expected), 'Fstat user-program command count differs')
    for row, (label, argv) in zip(commands, expected, strict=True):
        same(row['argv'], argv, 'Fstat user-program actual argv differs'); integer(row['exit'], 0, 'user tool exit')
        for stream in ('stdout', 'stderr'):
            path = directory / (label + '.' + stream)
            require(row[stream] == str(path) and sha(path.read_bytes()) == row[stream + '_sha256'],
                    'Fstat user-program tool output differs')
    return raw


def check_case(output, case, result, report, view, *, replay):
    output = Path(output)
    require(result.get('status') == 'PASS', 'Original fstat case did not pass')
    same(result['case'], case, 'Fstat case inventory differs')
    same(result['runtime_image'], view['executable']['image'], 'Fstat case image differs')
    program, fixture, machine = result['program'], result['fixture'], result['machine']
    frozen = report['all_inputs_frozen_monotonic_ns']
    raw = program_binding(output, program, case, frozen)
    same(fixture['program'], program, 'Fstat fixture/program metadata differ')
    require(fixture['image'] == str(output / 'disk/ext2.img'), 'Fstat disk belongs to another case')
    same(read_json((output / 'disk/runtime-fixture.json').read_bytes()), fixture, 'Saved fstat fixture differs')
    same(read_json((output / 'machine.json').read_bytes()), machine, 'Saved fstat machine differs')
    integer(fixture['block_size'], case['block_size'], 'fstat ext2 block size')
    require(fixture['missing_second'] is False and result['program_created_after_runtime_and_observer_freeze'] is True and
            result['disk_unchanged'] is True and result['external_qmp_quit'] is True and
            result['guest_memory_or_register_mutation'] is False, 'Original fstat execution scope differs')
    require(machine['started_monotonic_ns'] > program['created_monotonic_ns'] and
            machine['finished_monotonic_ns'] >= machine['stopped_monotonic_ns'] >= machine['started_monotonic_ns'],
            'Fstat machine predates its input freeze')
    disk = Path(fixture['image']).read_bytes()
    require(sha(disk) == fixture['image_sha256'] == result['disk_before_sha256'] == result['disk_after_sha256'],
            'Fstat backing disk changed')
    integer(result['backing_disk_bytes_compared'], len(disk), 'fstat backing disk bytes')
    module = None
    if case['module_bytes']:
        module = output / 'module.bin'
        require(result['module']['path'] == str(module), 'Fstat module belongs to another case')
        integer(len(read_receipt(result['module'])), case['module_bytes'], 'fstat boot module bytes')
    else:
        require(result['module'] is None, 'Unexpected fstat boot module')
    launch = launch_binding(output, case, machine, report['tools']['qemu']['path'],
                            view['executable']['image'], fixture, module)
    journal = journal_binding(output, case, machine, view, fixture)
    observations = result['observations']
    same(read_json((output / 'observations.json').read_bytes()), observations, 'Saved fstat observations differ')
    if replay:
        with tempfile.TemporaryDirectory(prefix='hepta-current102-fstat-replay-') as name:
            destination = Path(name)
            for filename in ('debug.log', 'hardware.log'):
                (destination / filename).write_bytes((output / filename).read_bytes())
            observed = _observe(destination, view, fixture, machine, module)
            same(observed, observations, 'Unchanged complete fstat oracle replay differs')
            for filename in ('expected-calls.json', 'expected-memory.json'):
                require((destination / filename).read_bytes() == (output / filename).read_bytes(),
                        'Fstat independent replay output differs: ' + filename)
    check_observations(case, observations)
    require(raw == read_receipt({k: program[k] for k in ('path', 'bytes', 'sha256')}),
            'Fstat program changed during readback')
    return dict(launch=launch, journal=journal, original_oracle_replayed=replay)


def check_observations(case, observations):
    require(observations.get('status') == 'PASS' and observations.get('full_linux_acceptance') == 'HOLD',
            'Fstat observation status differs')
    plan = oracle.plan(case['variant']); calls = [row for row in plan if (row['nr'] & 0xffffffff) == 5]
    owned = [row for row in calls if not support.COPY <= row['rsi'] < support.COPY + 4096]
    for name, value in (('actual_syscalls', len(plan)), ('completed_returns', len(plan)),
                        ('fstat_calls', len(calls)), ('owned_fstat_calls', len(owned)),
                        ('legacy_fstat_calls', len(calls) - len(owned)),
                        ('complete_return_register_bytes_compared', len(plan) * 160)):
        integer(observations[name], value, 'fixed fstat case ' + name)
    for name in ('original_integer_registers_preserved', 'legacy_copy_window_retained',
                 'expected_physical_addresses_from_loader_and_requests', 'all_anonymous_pages_released',
                 'initial_six_frames_retained', 'all_transferred_physical_pages_observed_in_full',
                 'stat_abi_from_independent_specification', 'full_stat_required_for_zero_return',
                 'partial_prefix_retained_with_efault'):
        require(observations[name] is True, 'Missing original fstat observation: ' + name)
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                 'path_metadata_usercopy_qualified', 'general_usercopy_or_linux_compatibility_qualified'):
        require(observations[name] is False, 'Unsupported fstat observation: ' + name)
    integer(observations['actual_supervisor_page_faults'], 0, 'fstat guest page faults')
    for name in TOTAL_FIELDS:
        require(type(observations[name]) is int and observations[name] >= 0, 'Invalid fstat total: ' + name)


def totals(results):
    require(len(results) == 4, 'The complete original four-case fstat cohort is required')
    for case, result in zip(case_matrix(), results, strict=True):
        same(result['case'], case, 'Fixed fstat case order differs')
        require(result['status'] == 'PASS', 'A fixed fstat case failed')
        check_observations(case, result['observations'])
    totals = {name: sum(result['observations'][name] for result in results) for name in TOTAL_FIELDS}
    for name, value in dict(actual_syscalls=140, completed_returns=140, fstat_calls=70, owned_fstat_calls=66,
        legacy_fstat_calls=4, successful_fstat_calls=26, native_copied_bytes=3324, partial_fstat_transfers=8,
        zero_prefix_refusals=14, metadata_refusals=14, planner_refusals=8,
        noncontiguous_two_segment_transfers=4, complete_return_register_bytes_compared=22400).items():
        integer(totals[name], value, 'complete original fstat total ' + name)
    return dict(totals, boots=4, guest_executions=4, owned_getcwd_syscalls=0)


def run(args):
    output = Path(args.output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=file_identity(__file__),
        bounded_owned_fstat_qualified=False, full_linux_acceptance='HOLD', native_object_count=102,
        original_101_retained=True, one_runtime_image_for_all_cases=True,
        complete_current_and_transport_verified=False, all_sources_tools_images_and_disks_reread=False,
        case_attempts=0, results=[], case_bindings=[], privileged_host_executions=0,
        **dict.fromkeys(FALSE_CLAIMS, False))
    def save():
        write_json(output / 'report.json', report)
    try:
        inputs = prerequisites(args.image_report, args.transport_report)
        report.update(image_report=inputs['image_report'], transport_report=inputs['transport_report'],
            observer_view=inputs['view'], fstat_oracle_binding=inputs['fstat_oracle_binding'],
            fstat_ancestor_binding=inputs['fstat_ancestor_binding'], complete_current_and_transport_verified=True)
        report['source_inputs'] = capture_inputs(output, inputs)
        report['tools'], report['qemu_binding'] = common.tool_records(args.qemu, args.qemu_binary)
        commands = []
        version = original.command(output, 'qemu-version', [args.qemu, '--version'], commands)
        require(b'10.0.13' in version, 'Qualified fstat QEMU version differs')
        report.update(commands=commands, all_inputs_frozen_monotonic_ns=time.monotonic_ns()); save()
        for case in case_matrix():
            report['case_attempts'] += 1; save()
            try:
                result = original.run_case(output / case['name'], case, args, inputs['view'],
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
        check_inputs(report, full=True); common.check_tools(report)
        require(len({row['runtime_image']['sha256'] for row in report['results']}) == 1,
                'Fstat cases did not use a single current image')
        write_json(output / 'artifact-manifest.json', common.artifacts(output))
        report['artifact_manifest'] = file_identity(output / 'artifact-manifest.json')
        common.check_manifest(report)
        report.update(status='PASS', bounded_owned_fstat_qualified=True,
                      all_sources_tools_images_and_disks_reread=True)
    except BaseException as error:
        report.update(status='FAIL', bounded_owned_fstat_qualified=False, error=repr(error)); raise
    finally:
        save()
    return report


def verify_saved(path):
    path = Path(path).resolve(); raw = path.read_bytes(); report = read_json(raw)
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected completed current102 owned-fstat qualification')
    require(path == Path(report['output']) / 'report.json' and str(Path(report['output']).resolve()) == report['output'],
            'Saved fstat qualification path differs')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported saved fstat qualification: ' + name)
    for name in ('bounded_owned_fstat_qualified', 'original_101_retained', 'one_runtime_image_for_all_cases',
                 'complete_current_and_transport_verified', 'all_sources_tools_images_and_disks_reread'):
        require(report.get(name) is True, 'Missing saved fstat condition: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Saved fstat scope differs')
    integer(report.get('native_object_count'), 102, 'fstat image object count')
    integer(report.get('case_attempts'), 4, 'fstat case attempts')
    integer(report.get('privileged_host_executions'), 0, 'fstat privileged host executions')
    same(report['validator'], file_identity(__file__), 'Fstat qualification verifier changed')
    view = check_inputs(report, full=True); common.check_tools(report); common.check_manifest(report)
    require(len(report['results']) == len(report['case_bindings']) == 4, 'Saved fstat case inventory differs')
    for case, result, saved in zip(case_matrix(), report['results'], report['case_bindings'], strict=True):
        output = Path(report['output']) / case['name']
        same(read_json((output / 'report.json').read_bytes()), result, 'Saved fstat case report differs')
        observed = check_case(output, case, result, report, view, replay=True)
        same(dict(observed, original_oracle_replayed=False), saved, 'Saved fstat launch/journal binding differs')
    for name, value in totals(report['results']).items():
        integer(report.get(name), value, name)
    check_inputs(report); common.check_tools(report); common.check_manifest(report)
    require(path.read_bytes() == raw, 'Fstat report changed during saved replay')
    return dict(schema=SCHEMA + '.replay', status='PASS', report=common.receipt(path, raw),
        saved_guest_executions=4, new_guest_executions=0, new_compiler_invocations=0,
        unchanged_full_oracle_replays=4, bounded_owned_fstat_qualified=True,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image-report', 'transport-report', 'qemu', 'qemu-binary', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    if args.verify_only is not None:
        require(all(getattr(args, name) is None for name in ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')),
                'Saved fstat replay accepts no execution arguments')
        result = verify_saved(args.verify_only)
    else:
        names = ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')
        require(all(getattr(args, name) is not None for name in names),
                'Fstat execution requires current image/transport reports, fixed QEMU and a fresh output')
        for name in names:
            setattr(args, name, getattr(args, name).resolve())
        report = run(args)
        result = dict(status=report['status'], report=file_identity(Path(report['output']) / 'report.json'),
            bounded_owned_fstat_qualified=report['bounded_owned_fstat_qualified'], boots=report['boots'],
            actual_syscalls=report['actual_syscalls'], fstat_calls=report['fstat_calls'],
            native_copied_bytes=report['native_copied_bytes'], full_linux_acceptance='HOLD')
    print(json.dumps(result, sort_keys=True)); return result
