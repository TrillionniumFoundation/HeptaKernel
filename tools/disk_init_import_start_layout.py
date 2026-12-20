#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive and bind the import-start request copy in existing data padding."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start layout binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from hia_link_scalar_support import elf

BASE_COMMIT = 'a54e69f4fb3fdc3e8a23014d00c3d343376b13a9'
BASE_SHA256 = '62fc2721f6d9e81e339db779dcb304448a4658c05adb55db72ad335f539f9279'
BEGIN = '/* BEGIN HIA import-start request-copy authority. */\n'
END = '/* END HIA import-start request-copy authority. */\n'
ANCHOR = '.error "exec-fetch composite must remain 512 bytes"\n.endif\n'
COPY = 'import_start_request_copy'
CONTROL = 'import_start_control'
OLD_IMPORT = '''import_prepare_arguments_site:
    /* Only snapshot success reaches the ordinary HIA import handoff. */
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
import_prepare_call_site:
    call native_disk_init_import_prepare
import_prepare_call_return:
    testq %rax,%rax
    jne fatal_status
import_prepare_guard_return:
import_arguments_site:
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq import_request(%rip),%rdx
    movl $(import_request_end-import_request),%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
import_call_site:
    call ext2_vfs_import
import_call_return:
    testq %rax,%rax
    jne fatal_status
import_guard_return:
'''
NEW_IMPORT = '''import_start_arguments_site:
    /* Snapshot success admits the original prepare-then-import HIA owner. */
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq import_start_control(%rip),%rdx
    movl $619,%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
import_start_call_site:
    call native_disk_init_import_start
import_start_call_return:
    testq %rax,%rax
    jne fatal_status
import_start_guard_return:
'''
REQUEST = (struct.pack('<2Q', 46, 45)
           + struct.pack('<4Q', 1, 0, 0, 14) + b'/vfs/alpha.bin'
           + struct.pack('<4Q', 1, 0, 0, 13) + b'/vfs/beta.bin')
assert len(REQUEST) == 107


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def copy_block(source):
    first, last = 'import_request:\n', 'import_request_end:\n'
    assert source.count(first) == source.count(last) == 1
    begin = source.index(first)
    canonical = source[begin:source.index(last, begin) + len(last)]
    names = set(re.findall(r'\bimport_[A-Za-z_0-9]+\b', canonical))
    renamed = {name: ('import_start_request_copy' if name == 'import_request' else
        'import_start_request_copy_end' if name == 'import_request_end' else
        name.replace('import_', 'import_start_copy_', 1)) for name in names}
    copied = re.sub(r'\bimport_[A-Za-z_0-9]+\b', lambda m: renamed[m.group()], canonical)
    inverse = {value: key for key, value in renamed.items()}
    assert len(inverse) == len(renamed)
    assert re.sub(r'\bimport_start_[A-Za-z_0-9]+\b', lambda m: inverse[m.group()], copied) == canonical
    return (BEGIN + '.set import_start_control,exec_fetch_context\n' + copied
        + '.set import_start_control_end,import_start_request_copy_end\n'
        + '.if import_start_request_copy-exec_fetch_context_end != 0\n'
        + '.error "import-start request copy must immediately follow the runtime"\n.endif\n'
        + '.if import_start_request_copy_end-import_start_request_copy != 107\n'
        + '.error "import-start request copy must retain all 107 canonical bytes"\n.endif\n'
        + '.if import_start_control_end-import_start_control != 619\n'
        + '.error "import-start control authority must remain 619 bytes"\n.endif\n' + END)


def derive(original):
    assert sha(original) == BASE_SHA256
    source = original.decode()
    assert source.count(OLD_IMPORT) == source.count(ANCHOR) == 1
    assert BEGIN not in source and NEW_IMPORT not in source
    result = source.replace(OLD_IMPORT, NEW_IMPORT, 1).replace(ANCHOR, ANCHOR + copy_block(source), 1)
    calls = lambda text: Counter(re.findall(r'^\s+call ([A-Za-z_0-9]+)\s*$', text, re.M))
    wanted = calls(source)
    assert sum(wanted.values()) == 34
    for name in ('native_disk_init_import_prepare', 'ext2_vfs_import'):
        assert wanted[name] == 1
        del wanted[name]
    wanted['native_disk_init_import_start'] = 1
    assert calls(result) == wanted and sum(wanted.values()) == 33
    return result.encode()


def restore(proposed):
    source = proposed.decode()
    assert source.count(NEW_IMPORT) == source.count(BEGIN) == source.count(END) == 1
    begin, end = source.index(BEGIN), source.index(END) + len(END)
    assert source[begin:end] == copy_block(source)
    original = (source[:begin] + source[end:]).replace(NEW_IMPORT, OLD_IMPORT, 1).encode()
    assert sha(original) == BASE_SHA256
    assert derive(original) == proposed
    return original


def section_name(parsed, index):
    if index == 0xfff1:
        return 'ABS'
    matches = [name for name, row in parsed['sections'].items() if row['index'] == index]
    assert len(matches) == 1
    return matches[0]


def storage_symbols(parsed):
    named = [r['name'] for r in parsed['records'] if r['name']]
    assert len(named) == len(set(named)) == len(parsed['symbols'])
    result = {}
    for name, row in parsed['symbols'].items():
        section = section_name(parsed, row['section'])
        if section in ('.data', '.bss', '.rodata', 'ABS'):
            result[name] = dict(section=section, **{key: row[key] for key in ('info', 'other', 'value', 'size')})
    return result


def relocation_rows(parsed, section):
    row = parsed['sections'][section]
    assert row['type'] == 4 and row['stride'] == 24 and row['size'] % 24 == 0
    assert len(row['data']) == row['size']
    result = []
    for at in range(0, row['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', row['data'], at)
        assert info >> 32 < len(parsed['records'])
        result.append(dict(offset=offset, kind=info & 0xffffffff,
            symbol=parsed['records'][info >> 32], addend=addend))
    return result


def bind_relocations(before, after, section):
    old, new = relocation_rows(before, section), relocation_rows(after, section)
    assert len(old) == len(new)
    result = []
    for a, b in zip(old, new, strict=True):
        assert (a['offset'], a['kind']) == (b['offset'], b['kind'])
        # These storage relocations are complete absolute 64-bit pointers.
        assert a['kind'] == 1
        x, y = a['symbol'], b['symbol']
        xs, ys = section_name(before, x['section']), section_name(after, y['section'])
        assert xs == ys
        if x['name']:
            assert x['name'] == y['name'] and a['addend'] == b['addend']
            target = x['name']
        else:
            old_value, new_value = x['value'] + a['addend'], y['value'] + b['addend']
            names = [name for name, row in before['symbols'].items()
                if row['section'] == x['section'] and row['value'] == old_value
                and name in after['symbols'] and after['symbols'][name]['section'] == y['section']
                and after['symbols'][name]['value'] == new_value]
            assert names, (section, a['offset'], xs, old_value, new_value)
            target = sorted(names)[0]
        if section == '.rela.data':
            assert a['offset'] + 8 <= 624 or a['offset'] >= 731
        result.append(dict(offset=a['offset'], kind=a['kind'], target=target, target_section=xs))
    return result


def bind_object_transport(before, after):
    text = after['sections']['.text.boot']
    raw, index = text['data'], text['index']

    def address(name):
        row = after['symbols'][name]
        assert row['section'] == index
        return row['value']

    def call_inventory(parsed):
        code = parsed['sections']['.text.boot']['data']
        result = Counter()
        for row in relocation_rows(parsed, '.rela.text.boot'):
            if row['kind'] == 4:
                at = row['offset']
                assert code[at - 1:at + 4] == b'\xe8' + bytes(4)
                assert row['symbol']['section'] == 0 and row['symbol']['name'] and row['addend'] == -4
                result[row['symbol']['name']] += 1
        return result

    previous = call_inventory(before)
    assert sum(previous.values()) == 34
    for name in ('native_disk_init_import_prepare', 'ext2_vfs_import'):
        assert previous[name] == 1
        del previous[name]
    previous['native_disk_init_import_start'] = 1
    observed = call_inventory(after)
    assert observed == previous and sum(observed.values()) == 33
    relocs = {row['offset']: row for row in relocation_rows(after, '.rela.text.boot')}
    assert len(relocs) == len(relocation_rows(after, '.rela.text.boot'))

    def bind_call(site, target):
        assert raw[site:site + 5] == b'\xe8' + bytes(4)
        row = relocs[site + 1]
        assert row['kind'] == 4 and row['symbol']['name'] == target and row['addend'] == -4

    def guard(at, end):
        wanted = bytes.fromhex('48 85 c0 0f 85') + struct.pack('<i', address('fatal_status') - (at + 9))
        assert end == at + 9 and raw[at:end] == wanted
        return wanted

    site = address('import_start_arguments_site')
    called, returned = address('import_start_call_site'), address('import_start_call_return')
    finished = address('import_start_guard_return')
    args = (b'\xbf' + struct.pack('<I', 0x800000) + b'\xbe' + struct.pack('<I', 4194304)
        + bytes.fromhex('48 8d 15') + bytes(4) + b'\xb9' + struct.pack('<I', 619)
        + bytes.fromhex('4c 8d 05') + bytes(4) + bytes.fromhex('41 b9') + struct.pack('<I', 9024))
    assert len(args) == 35 and site + 35 == called and called + 5 == returned
    assert raw[site:called] == args
    for displacement, target in ((13, CONTROL), (25, 'state')):
        row = relocs[site + displacement]
        target_row = after['symbols'][target]
        assert row['kind'] == 2 and row['symbol']['section'] == target_row['section']
        assert row['symbol']['value'] + row['addend'] + 4 == target_row['value']
    bind_call(called, 'native_disk_init_import_start')
    result_guard = guard(returned, finished)
    assert finished == address('exec_start_arguments_site')
    assert site == address('snapshot_guard_return')
    snapshot = address('snapshot_arguments_site')
    snapshot_called, snapshot_returned = address('snapshot_call_site'), address('snapshot_call_return')
    snapshot_args = (b'\xbf' + struct.pack('<I', 0x800000) + b'\xbe' + struct.pack('<I', 4194304)
        + bytes.fromhex('31 d2') + b'\xb9' + struct.pack('<I', 8192)
        + bytes.fromhex('41 b8') + struct.pack('<I', 1000000))
    assert len(snapshot_args) == 23 and snapshot + 23 == snapshot_called and snapshot_called + 5 == snapshot_returned
    assert raw[snapshot:snapshot_called] == snapshot_args
    bind_call(snapshot_called, 'native_vfs_snapshot')
    snapshot_guard = guard(snapshot_returned, site)
    for prefix in ('import_prepare', 'import'):
        for suffix in ('arguments_site', 'call_site', 'call_return', 'guard_return'):
            assert prefix + '_' + suffix not in after['symbols']
    return dict(native_export='native_disk_init_import_start', root_bytes=[4194304, 619, 9024],
        original_assembly_call_sites=34, new_assembly_call_sites=33, object_call_inventory=dict(observed),
        snapshot_arguments_hex=snapshot_args.hex(), snapshot_status_guard_hex=snapshot_guard.hex(),
        argument_bytes_hex=args.hex(), status_guard_hex=result_guard.hex(),
        complete_status_bits=64, snapshot_zero_required_before_entry=True,
        next_stage_after_exact_zero=True, original_two_calls_replaced_by_one=True,
        object_relocations_only=True, linked_runtime_transport_proof=False, native_entries=0)


def bind_storage_objects(original, proposed):
    assert struct.unpack_from('<HH', original, 16) == struct.unpack_from('<HH', proposed, 16) == (1, 62)
    before, after = elf(original), elf(proposed)
    old, new = storage_symbols(before), storage_symbols(after)
    assert len(old) == 133
    assert all(name in new and row == new[name] for name, row in old.items())
    data_index = after['sections']['.data']['index']
    for name, value in ((CONTROL, 112), (COPY, 624), (COPY + '_end', 731), (CONTROL + '_end', 731)):
        row = after['symbols'][name]
        assert row['section'] == data_index and row['value'] == value and row['size'] == 0
    assert new['runtime_state']['value'] == new['exec_fetch_context']['value'] == 112
    assert new['exec_fetch_context_end']['value'] == 624
    assert new['system_context']['value'] == 4096 and new['state']['value'] == 74208
    for name in ('.data', '.rodata', '.bss', '.multiboot'):
        a, b = before['sections'][name], after['sections'][name]
        assert all(a[key] == b[key] for key in ('type', 'flags', 'size', 'alignment'))
        if name == '.bss':
            assert a['type'] == 8  # NOBITS has no file-backed payload to compare.
        elif name != '.data':
            assert a['data'] == b['data'] and len(a['data']) == a['size']
    a, b = before['sections']['.data']['data'], after['sections']['.data']['data']
    assert len(a) == len(b) == 126976 and a[624:731] == bytes(107)
    assert a[:624] == b[:624] and a[731:] == b[731:]
    request, end = old['import_request']['value'], old['import_request_end']['value']
    canonical = before['sections']['.rodata']['data'][request:end]
    assert canonical == REQUEST == b[624:731]
    relocations = {name: bind_relocations(before, after, name) for name in ('.rela.data', '.rela.rodata')}
    assert len(relocations['.rela.data']) == 17 and len(relocations['.rela.rodata']) == 275
    return dict(status='PASS_IMPORT_START_STORAGE_OBJECT_PAIR',
        original_object_sha256=sha(original), proposed_object_sha256=sha(proposed),
        original_storage_symbols_preserved=len(old), storage_symbols=new,
        permitted_data_region=[624, 731], actual_changed_data_bytes=sum(x != y for x, y in zip(a, b, strict=True)),
        complete_data_bytes_equal=False, data_outside_copy_equal=True,
        canonical_request_bytes=107, canonical_request_sha256=sha(canonical),
        control_region=[112, 731], runtime_region=[112, 624], state_region=[74208, 83232],
        canonical_readonly_request_preserved=True, copied_request_in_writable_data=True,
        nobits_shape_preserved=True, storage_relocations=relocations,
        object_transport=bind_object_transport(before, after),
        linked_runtime_physical_proof=False, full_runtime_stack_proof=False,
        native_entries=0, guest_executions=0, full_linux_acceptance='HOLD')


def prior_gap_contracts():
    result = {}
    # The copy is startup[544:651], measured from boot_request at .data+80.
    for name, field in (('memory-admit', 'untouched_startup_regions'), ('paging-start', 'startup_preserved_regions')):
        path = ROOT / ('compatibility/disk-init-' + name + '-abi.json')
        contract = json.loads(path.read_bytes())
        assert sha((ROOT / contract['source']).read_bytes()) == contract['source_sha256']
        covering = [[offset, count] for offset, count in contract[field] if offset <= 544 and 651 <= offset + count]
        assert len(covering) == 1
        result[name] = dict(abi_sha256=sha(path.read_bytes()), source=contract['source'],
            source_sha256=contract['source_sha256'], preserved_region=covering[0], copy_region=[544, 651])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raw = args.source.read_bytes()
    proposed = derive(raw)
    assert restore(proposed) == raw
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(proposed)
    print(json.dumps(dict(status='PASS_EXACT_SOURCE_DERIVATION', source_sha256=BASE_SHA256,
        proposed_source_sha256=sha(proposed), original_call_sites=34, proposed_call_sites=33,
        prior_gap_contracts=prior_gap_contracts(), native_compiles=0, native_entries=0,
        guest_executions=0, runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    main()
