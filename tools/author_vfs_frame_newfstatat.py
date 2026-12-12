#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Attach the complete qualified ordinary newfstatat owner to the frame.

Only the wrapper's metadata-number predicate and local dispatch target change.
The original metadata packet branch is retained byte-for-byte. An exact inverse
recovers the published pathname-stat frame before the unchanged previous author
validates its full predecessor chain. No native code is emitted by this tool.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Frame newfstatat authoring requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools')]
import author_vfs_frame_path_stat as previous

SOURCE = ROOT / 'src/x86_vfs_frame_bridge.hepta'
ABI = ROOT / 'compatibility/x86-vfs-frame-bridge-abi.json'
PREVIOUS_AUTHOR = Path(previous.__file__).resolve()
COMPONENT_SOURCE = ROOT / 'src/x86_vfs_newfstatat.hepta'
COMPONENT_ABI = ROOT / 'compatibility/native-vfs-newfstatat-abi.json'
COMPONENT_AUTHOR = ROOT / 'tools/author_x86_vfs_newfstatat.py'
COMPONENT_SUPPORT = ROOT / 'tests/vfs_newfstatat_support.py'
BASE_COMMIT = '822aba0279f93e4921b37d7f49d32cf35802055b'
PREVIOUS_FRAME_COMMIT = '7c0de71ce6af54693d48ac289d8b13024b0d88d2'
BASE_SOURCE_SHA256 = '975611e1e6cc7b26f08a5dcdde6beac12f1c4c973c7a3c9edbf5bc08ab08f10d'
BASE_ABI_SHA256 = '85a0efee9503de226873ec95d9dc254432e0f6a0b90c8ea68a8e65453cbe53c5'
PINNED = {
    PREVIOUS_AUTHOR: '9aec9b0350d2a8060e1d42bd5e0256fe16b184dccc004ff38815814e466a1dbf',
    COMPONENT_SOURCE: '29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e',
    COMPONENT_ABI: 'e2834840a7e845bfd0e0d07808ac8df914a6891debb123923e8e64042d8aad94',
    COMPONENT_AUTHOR: '0d9e8403d9136027861c58adfe99ad1e5c39275267dc958c79e92ba8f0552c51',
    COMPONENT_SUPPORT: '8dfb7091e8589b564b201b2d29da84aa0f171efe18b091b618cd7a27b0aa30fb',
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()
functions = previous.functions
encoded = previous.encoded

OLD_PREDICATE = b'''block path_stat_number(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,path_number:u64)
  path_stat:u64 = const() {"value":4}
  path_lstat:u64 = const() {"value":6}
  path_is_stat:bool = compare.eq(path_number,path_stat)
  path_is_lstat:bool = compare.eq(path_number,path_lstat)
  path_selected:bool = bool.or(path_is_stat,path_is_lstat)
  branch path_selected path_stat_packet(path_raw,path_user,path_context) dispatch(path_raw,path_user,path_context)
'''
NEW_PREDICATE = b'''block path_stat_number(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,path_number:u64)
  path_stat:u64 = const() {"value":4}
  path_lstat:u64 = const() {"value":6}
  path_newfstatat:u64 = const() {"value":262}
  path_is_stat:bool = compare.eq(path_number,path_stat)
  path_is_lstat:bool = compare.eq(path_number,path_lstat)
  path_is_newfstatat:bool = compare.eq(path_number,path_newfstatat)
  path_existing:bool = bool.or(path_is_stat,path_is_lstat)
  path_selected:bool = bool.or(path_existing,path_is_newfstatat)
  branch path_selected path_stat_packet(path_raw,path_user,path_context) dispatch(path_raw,path_user,path_context)
'''
OLD_CALL = b'  path_result:u64 = call(path_request,path_dispatch_user,path_state) {"function":"native_vfs_path_stat"}\n'
NEW_CALL = b'  path_result:u64 = call(path_request,path_dispatch_user,path_state) {"function":"frame_path_metadata_select"}\n'
SELECTOR = b'''fn frame_path_metadata_select(select_start_q:readbuf,select_start_user:mutbuf,select_start_state:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(select_start_q:readbuf,select_start_user:mutbuf,select_start_state:readbuf)
  select_number_at:usize = const() {"value":0}
  select_number_full:u64 = call(select_start_q,select_number_at) {"function":"read_req"}
  select_low32_mask:u64 = const() {"value":4294967295}
  select_number:u64 = bit.and(select_number_full,select_low32_mask)
  select_newfstatat:u64 = const() {"value":262}
  select_is_newfstatat:bool = compare.eq(select_number,select_newfstatat)
  branch select_is_newfstatat at(select_start_q,select_start_user,select_start_state) path(select_start_q,select_start_user,select_start_state)
block at(select_at_q:readbuf,select_at_user:mutbuf,select_at_state:readbuf)
  select_at_result:u64 = call(select_at_q,select_at_user,select_at_state) {"function":"native_vfs_newfstatat"}
  ret(select_at_result)
block path(select_path_q:readbuf,select_path_user:mutbuf,select_path_state:readbuf)
  select_path_result:u64 = call(select_path_q,select_path_user,select_path_state) {"function":"native_vfs_path_stat"}
  ret(select_path_result)
end
'''


def component_body():
    for path, expected in PINNED.items():
        assert sha(path.read_bytes()) == expected, str(path)
    header = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_vfs_newfstatat)\n'
    source = COMPONENT_SOURCE.read_bytes()
    assert source.startswith(header)
    body = source[len(header):]
    parts = functions(body)
    assert len(parts) == 26 and b''.join(parts.values()) == body
    assert body.startswith(b'fn native_vfs_newfstatat(')
    assert all(name == 'native_vfs_newfstatat' or name.startswith('nfat_') for name in parts)
    return body


def compose(current=None):
    """Recover complete 19-frame bytes, then rerun its unchanged author."""
    body = component_body()
    current = SOURCE.read_bytes() if current is None else bytes(current)
    if sha(current) == BASE_SOURCE_SHA256:
        predecessor = current
    else:
        suffix = SELECTOR + body
        assert current.endswith(suffix)
        edited = current[:-len(suffix)]
        assert edited.count(NEW_PREDICATE) == edited.count(NEW_CALL) == 1
        assert OLD_PREDICATE not in edited and OLD_CALL not in edited
        predecessor = edited.replace(NEW_PREDICATE, OLD_PREDICATE, 1).replace(NEW_CALL, OLD_CALL, 1)
    assert sha(predecessor) == BASE_SOURCE_SHA256
    restored, previous_contract = previous.compose(predecessor)
    assert restored == predecessor
    assert sha(encoded(previous_contract)) == BASE_ABI_SHA256
    assert predecessor.count(OLD_PREDICATE) == predecessor.count(OLD_CALL) == 1
    assert NEW_PREDICATE not in predecessor and NEW_CALL not in predecessor
    edited = predecessor.replace(OLD_PREDICATE, NEW_PREDICATE, 1).replace(OLD_CALL, NEW_CALL, 1)
    source = edited + SELECTOR + body
    old_functions, added_functions, available = functions(predecessor), functions(body), functions(source)
    assert len(old_functions) == 45 and len(added_functions) == 26
    assert set(old_functions).isdisjoint(added_functions)
    assert 'frame_path_metadata_select' not in old_functions and 'frame_path_metadata_select' not in added_functions
    assert len(available) == 72
    retained = {name: original for name, original in old_functions.items() if name != 'native_vfs_frame_bridge'}
    assert len(retained) == 44
    assert all(available[name] == original for name, original in retained.items())
    assert all(available[name] == original for name, original in added_functions.items())
    assert available['frame_path_metadata_select'] == SELECTOR
    imports = re.findall(rb'^import ([A-Za-z_0-9]+)\(', source, re.M)
    assert imports == [b'native_vfs_open_packet', b'native_vfs_user_stage_in',
                       b'native_linux_vfs_dispatch', b'native_vfs_user_stage_out']
    assert re.findall(rb'^exports\(([^\n]+)\)', source, re.M) == re.findall(rb'^exports\(([^\n]+)\)', predecessor, re.M)
    assert set(re.findall(rb'"function":"([^"]+)"', source)) <= {name.encode() for name in available} | set(imports)
    assert source.count(b'"function":"native_vfs_open_packet"') == 2
    assert source.count(b'"function":"native_vfs_path_stat"') == 1
    assert source.count(b'"function":"native_vfs_newfstatat"') == 1
    assert source.count(b'"function":"frame_path_metadata_select"') == 1
    packet = previous.PATH_BLOCKS.split(b'block path_stat_packet(', 1)[1].split(b'block path_stat_dispatch(', 1)[0]
    assert source.count(b'block path_stat_packet(' + packet) == 1
    shape = dict(bytes=len(source), functions=len(available),
        blocks=len(re.findall(rb'^block ', source, re.M)),
        operation_and_terminator_lines=len(re.findall(rb'^  \S', source, re.M)))
    assert shape['bytes'] < 1048576 and shape['functions'] < 128
    assert shape['blocks'] < 1536 and shape['operation_and_terminator_lines'] < 8192
    contract = copy.deepcopy(previous_contract)
    contract.update(schema='heptakernel.x86-vfs-frame-bridge-abi.v3', source_sha256=sha(source), shape=shape,
        previous_source_lineage=copy.deepcopy(previous_contract['source_lineage']),
        source_lineage=dict(base_commit=BASE_COMMIT, previous_frame_commit=PREVIOUS_FRAME_COMMIT,
            base_source_sha256=BASE_SOURCE_SHA256, base_abi_sha256=BASE_ABI_SHA256,
            previous_author=str(PREVIOUS_AUTHOR.relative_to(ROOT)), previous_author_sha256=PINNED[PREVIOUS_AUTHOR],
            exact_inverse_recovers_complete_base=True, unchanged_previous_author_recomposes_base=True,
            replaced_predicate_before_sha256=sha(OLD_PREDICATE), replaced_predicate_after_sha256=sha(NEW_PREDICATE),
            replaced_call_before_sha256=sha(OLD_CALL), replaced_call_after_sha256=sha(NEW_CALL),
            inserted_local_selector_sha256=sha(SELECTOR), complete_newfstatat_body_sha256=sha(body),
            unchanged_packet_block_sha256=sha(b'block path_stat_packet(' + packet),
            unchanged_previous_function_count=len(retained),
            unchanged_previous_functions={name: sha(original) for name, original in retained.items()}),
        metadata_dispatch=dict(syscall_numbers=[4, 6, 262], syscall_number_low32=True,
            local_selector='frame_path_metadata_select', selector_body_sha256=sha(SELECTOR),
            existing_path_stat_numbers=[4, 6], newfstatat_number=262,
            packet_provider='native_vfs_open_packet', provider_calls_in_object=2,
            existing_packet_branch_byte_identical=True, all_packet_loans_end_before_selector=True,
            full64_component_result_retained=True, no_additional_external_imports=True),
        newfstatat_owner=dict(source=str(COMPONENT_SOURCE.relative_to(ROOT)), source_sha256=PINNED[COMPONENT_SOURCE],
            abi=str(COMPONENT_ABI.relative_to(ROOT)), abi_sha256=PINNED[COMPONENT_ABI],
            author=str(COMPONENT_AUTHOR.relative_to(ROOT)), author_sha256=PINNED[COMPONENT_AUTHOR],
            support=str(COMPONENT_SUPPORT.relative_to(ROOT)), support_sha256=PINNED[COMPONENT_SUPPORT],
            local_function='native_vfs_newfstatat', syscall_number=262, syscall_number_low32=True,
            exact_root_bytes=[224, 4096, 9024], result='u64', stat_bytes=144,
            register_offsets=dict(number=0, dirfd=24, pathname=32, output=40, flags=64),
            dirfd_signed_low32=True, flags_low32=True, pathname_and_output_full64=True,
            original_body_unchanged=True, complete_body_sha256=sha(body), complete_functions=26,
            context_views=copy.deepcopy(previous_contract['path_stat_owner']['context_views']),
            packet_provider='native_vfs_open_packet', provider_calls_in_object=2,
            all_packet_loans_end_before_metadata=True, readonly_packet_and_canonical_state=True,
            metadata_result_preserved_full64=True, packet_published_even_on_metadata_errno=True,
            stage_arena_unchanged=True, process_record_unchanged=True,
            packet_provider_nonzero_maps_to=-5, descriptor_open_close_operations=0,
            fixed_user_window=[0x600000, 0x601000], new_privileged_or_transport_operations=0))
    return source, contract


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    source, contract = compose()
    if args.check:
        assert SOURCE.read_bytes() == source
        assert ABI.read_bytes() == encoded(contract)
    else:
        for path, raw in ((SOURCE, source), (ABI, encoded(contract))):
            temporary = path.with_suffix(path.suffix + '.new')
            temporary.write_bytes(raw)
            temporary.replace(path)
    print(json.dumps(dict(status='PASS', checked=args.check, source_sha256=sha(source),
        abi_sha256=sha(encoded(contract)), shape=contract['shape'],
        complete_predecessor_recovered=True, native_calls=0, guest_boots=0), sort_keys=True))


if __name__ == '__main__':
    main()
