#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Attach the frozen ordinary pathname-stat body to the ordinary frame bridge.

The source is a reversible, hash-bound edit of the published wrapper. The
resident bridge, raw-frame adapter, fstat body and complete pathname-stat body
are retained exactly. Python authors HIA text; the pinned disjoint compiler
alone emits machine code. No compiler, profile or privileged terminal changes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Frame path-stat authoring requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_frame_bridge.hepta'
ABI = ROOT / 'compatibility/x86-vfs-frame-bridge-abi.json'
RESIDENT = ROOT / 'src/x86_vfs_resident_bridge.hepta'
ADAPTER = ROOT / 'src/x86_vfs_syscall_frame.hepta'
FSTAT = ROOT / 'src/x86_vfs_fstat.hepta'
PATH_STAT = ROOT / 'src/x86_vfs_path_stat.hepta'
PATH_ABI = ROOT / 'compatibility/native-vfs-path-stat-abi.json'
BASE_COMMIT = 'a05e12f796a7f3f776c98923412c936b76b75eb0'
BASE_SOURCE_SHA256 = '4fcdbbe974702b50f1ceb8cc1c42dca10e77e22a9d9410dc9431df405fe06dc4'
BASE_ABI_SHA256 = 'eb66103d38b1e7ca7b4d029edc5c825686aef624951120cfc89e286ab62c0ce3'
BASE_WRAPPER_SHA256 = 'ba9e8f86ebb4b829aa9deef9c09ec6904309fd8e05bdc14d2c825f9e64cd1ee9'
BASE_PREFIX_SHA256 = 'c56f21a9337703631b15487f682b3abe70047924e543fd729469f803ca89b6f4'
PINNED = {
    RESIDENT: 'f51b9819262260a5b63b380f8252b780c89ac3575ae899b6d0cee50b10d7616f',
    ADAPTER: '4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326',
    FSTAT: '35928d4a517706f792e01509f968140a75e22c083f2e431838475e35b7aaaff8',
    PATH_STAT: '50f20db8d2b603d8c49c237c76117e7edac6d97dff703c7460f021639a26ccf0',
    PATH_ABI: 'e6dcff804764515d1cd2be3ed938326edaee2686153b4d871200164766352c05',
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()

BASE_CONTRACT = dict(
    arguments=['raw:mutbuf', 'user:mutbuf', 'context:mutbuf'],
    assembly_frame_adapter_calls=0,
    context_regions=dict(adapter_request=dict(bytes=16, offset=13664),
        bridge=dict(bytes=13536, offset=0), process=dict(bytes=32, offset=13680),
        saved=dict(bytes=128, offset=13536)),
    exact_root_bytes=[160, 4096, 13712], export='native_vfs_frame_bridge',
    frame_adapter_inside_bridge=True, full_linux_acceptance='HOLD',
    metadata_owner=dict(local_function='native_vfs_fstat', original_body_unchanged=True,
        source='src/x86_vfs_fstat.hepta', source_sha256=PINNED[FSTAT],
        stat_bytes=144, syscall_number=5),
    mixed_profile_prelink_claimed=False, ordinary_abi_records=68,
    ordinary_graph_objects=32, ordinary_prelink_capacity=32, ordinary_rel32_calls=41,
    original_adapter_body_unchanged_except_local_name=True,
    original_adapter_source='src/x86_vfs_syscall_frame.hepta',
    original_adapter_source_sha256=PINNED[ADAPTER],
    original_bridge_body_unchanged=True, original_bridge_source='src/x86_vfs_resident_bridge.hepta',
    original_bridge_source_sha256=PINNED[RESIDENT],
    process_lifecycle=dict(active_record=[0, 0, 0, 0],
        address_space_and_device_resources_retained=True, cleanup_failure_return=18,
        exit_closes_all_canonical_descriptors=True, gid=0, pid=1, ppid=0,
        states=dict(active=0, cleanup_failed=2, exited=1), stopped_or_malformed_return=17,
        terminal_record_fields=['state', 'exit_status_low8', 'terminating_syscall', 'cleanup_result'],
        terminal_return=16, tid=1, uid=0),
    profile='hepta.hia.program.disjoint.v1', result='u32',
    schema='heptakernel.x86-vfs-frame-bridge-abi.v1',
    source='src/x86_vfs_frame_bridge.hepta', source_sha256=BASE_SOURCE_SHA256)

OLD_SELECTOR = b'  branch is_fstat metadata(metadata_raw,metadata_user,metadata_context) dispatch(metadata_raw,metadata_user,metadata_context)\n'
NEW_SELECTOR = b'  branch is_fstat metadata(metadata_raw,metadata_user,metadata_context) path_stat_number(metadata_raw,metadata_user,metadata_context,metadata_number)\n'
INSERT_AT = b'block exit_begin(exit_begin_context:mutbuf,exit_begin_number:u64)\n'
PATH_BLOCKS = b'''block path_stat_number(path_raw:mutbuf,path_user:mutbuf,path_context:mutbuf,path_number:u64)
  path_stat:u64 = const() {"value":4}
  path_lstat:u64 = const() {"value":6}
  path_is_stat:bool = compare.eq(path_number,path_stat)
  path_is_lstat:bool = compare.eq(path_number,path_lstat)
  path_selected:bool = bool.or(path_is_stat,path_is_lstat)
  branch path_selected path_stat_packet(path_raw,path_user,path_context) dispatch(path_raw,path_user,path_context)
block path_stat_packet(packet_raw:mutbuf,packet_user:mutbuf,packet_context:mutbuf)
  packet_saved_at:usize = const() {"value":13536}
  packet_saved_size:usize = const() {"value":128}
  packet_namespace_at:usize = const() {"value":0}
  packet_namespace_size:usize = const() {"value":96}
  packet_destination_at:usize = const() {"value":96}
  packet_destination_size:usize = const() {"value":224}
  packet_saved:readbuf = borrow.read_range(packet_context,packet_saved_at,packet_saved_size)
  packet_namespace:readbuf = borrow.read_range(packet_context,packet_namespace_at,packet_namespace_size)
  packet_destination:mutbuf = borrow.mut_range(packet_context,packet_destination_at,packet_destination_size)
  packet_status:u32 = call(packet_saved,packet_namespace,packet_destination) {"function":"native_vfs_open_packet"}
  _ = loan.end(packet_destination)
  _ = loan.end(packet_namespace)
  _ = loan.end(packet_saved)
  packet_success:u32 = const() {"value":0}
  packet_ok:bool = compare.eq(packet_status,packet_success)
  branch packet_ok path_stat_dispatch(packet_raw,packet_user,packet_context) path_stat_packet_error(packet_raw,packet_context)
block path_stat_dispatch(path_dispatch_raw:mutbuf,path_dispatch_user:mutbuf,path_dispatch_context:mutbuf)
  path_request_at:usize = const() {"value":96}
  path_request_size:usize = const() {"value":224}
  path_state_at:usize = const() {"value":4512}
  path_state_size:usize = const() {"value":9024}
  path_request:readbuf = borrow.read_range(path_dispatch_context,path_request_at,path_request_size)
  path_state:readbuf = borrow.read_range(path_dispatch_context,path_state_at,path_state_size)
  path_result:u64 = call(path_request,path_dispatch_user,path_state) {"function":"native_vfs_path_stat"}
  _ = loan.end(path_state)
  _ = loan.end(path_request)
  jump prepare_result(path_dispatch_raw,path_dispatch_context,path_result)
block path_stat_packet_error(path_error_raw:mutbuf,path_error_context:mutbuf)
  path_packet_error:u64 = const() {"value":18446744073709551611}
  jump prepare_result(path_error_raw,path_error_context,path_packet_error)
'''


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def functions(raw):
    rows = re.findall(rb'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', raw, re.M | re.S)
    result = {name.decode(): body for body, name in rows}
    assert len(result) == len(rows)
    return result


def retained_parts():
    for path, digest in PINNED.items():
        assert sha(path.read_bytes()) == digest, str(path)
    resident = RESIDENT.read_bytes()
    old = b'exports(native_vfs_resident_bridge)\n'
    new = b'exports(native_vfs_resident_bridge,native_vfs_frame_bridge)\n'
    assert resident.count(old) == 1
    adapter_header, adapter = ADAPTER.read_bytes().split(b'\n', 1)
    assert adapter_header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert adapter.startswith(b'fn f0(') and adapter.count(b'fn f0(') == 1
    prefix = resident.replace(old, new, 1) + adapter.replace(b'fn f0(', b'fn frame_bridge_adapter(', 1)
    assert sha(prefix) == BASE_PREFIX_SHA256
    bodies = []
    for path, export in ((FSTAT, 'native_vfs_fstat'), (PATH_STAT, 'native_vfs_path_stat')):
        header = ('hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(' + export + ')\n').encode()
        raw = path.read_bytes(); assert raw.startswith(header)
        body = raw[len(header):]; assert body.startswith(('fn ' + export + '(').encode())
        bodies.append(body)
    return prefix, *bodies


def compose(current=None):
    """Invert the declared edit and require the complete published predecessor."""
    assert sha(encoded(BASE_CONTRACT)) == BASE_ABI_SHA256
    prefix, fstat, path_stat = retained_parts()
    current = SOURCE.read_bytes() if current is None else bytes(current)
    assert current.startswith(prefix)
    if sha(current) == BASE_SOURCE_SHA256:
        assert current.endswith(fstat)
        wrapper = current[len(prefix):-len(fstat)]
    else:
        assert current.endswith(fstat + path_stat)
        wrapper = current[len(prefix):-len(fstat + path_stat)]
        assert wrapper.count(NEW_SELECTOR) == wrapper.count(PATH_BLOCKS) == 1
        assert OLD_SELECTOR not in wrapper
        wrapper = wrapper.replace(PATH_BLOCKS, b'', 1).replace(NEW_SELECTOR, OLD_SELECTOR, 1)
    assert sha(wrapper) == BASE_WRAPPER_SHA256
    assert sha(prefix + wrapper + fstat) == BASE_SOURCE_SHA256
    assert wrapper.startswith(b'fn native_vfs_frame_bridge(')
    assert len(functions(wrapper)) == 1
    assert wrapper.count(OLD_SELECTOR) == wrapper.count(INSERT_AT) == 1
    replacement = wrapper.replace(OLD_SELECTOR, NEW_SELECTOR, 1).replace(INSERT_AT, PATH_BLOCKS + INSERT_AT, 1)
    source = prefix + replacement + fstat + path_stat
    available = functions(source)
    assert len(available) == 45 and not set(functions(prefix + wrapper + fstat)) & set(functions(path_stat))
    assert b''.join(functions(path_stat).values()) == path_stat
    assert all(available[name] == body for name, body in functions(prefix + fstat + path_stat).items())
    imports = re.findall(rb'^import ([A-Za-z_0-9]+)\(', source, re.M)
    assert imports == [b'native_vfs_open_packet', b'native_vfs_user_stage_in',
                       b'native_linux_vfs_dispatch', b'native_vfs_user_stage_out']
    assert set(re.findall(rb'"function":"([^"]+)"', source)) <= {name.encode() for name in available} | set(imports)
    assert source.count(b'"function":"native_vfs_open_packet"') == 2
    assert source.count(b'"function":"native_vfs_path_stat"') == 1
    assert source.count(b'\nexports(') == 1
    shape = dict(bytes=len(source), functions=len(available),
        blocks=len(re.findall(rb'^block ', source, re.M)),
        operation_and_terminator_lines=len(re.findall(rb'^  \S', source, re.M)))
    assert shape['bytes'] < 1048576 and shape['functions'] < 128
    assert shape['blocks'] < 1536 and shape['operation_and_terminator_lines'] < 8192
    contract = json.loads(encoded(BASE_CONTRACT))
    contract.update(schema='heptakernel.x86-vfs-frame-bridge-abi.v2',
        source_sha256=sha(source), ordinary_rel32_calls=42,
        source_lineage=dict(base_commit=BASE_COMMIT, base_source_sha256=BASE_SOURCE_SHA256,
            base_abi_sha256=BASE_ABI_SHA256, base_wrapper_sha256=BASE_WRAPPER_SHA256,
            original_prefix_sha256=sha(prefix), exact_inverse_recovers_complete_base=True,
            replaced_selector_before_sha256=sha(OLD_SELECTOR), replaced_selector_after_sha256=sha(NEW_SELECTOR),
            inserted_blocks_sha256=sha(PATH_BLOCKS), changed_wrapper_sha256=sha(replacement),
            unchanged_fstat_body_sha256=sha(fstat)),
        path_stat_owner=dict(source='src/x86_vfs_path_stat.hepta', source_sha256=PINNED[PATH_STAT],
            abi='compatibility/native-vfs-path-stat-abi.json', abi_sha256=PINNED[PATH_ABI],
            local_function='native_vfs_path_stat', syscall_numbers=[4, 6], syscall_number_low32=True,
            exact_root_bytes=[224, 4096, 9024], result='u64', stat_bytes=144,
            original_body_unchanged=True, complete_body_sha256=sha(path_stat), complete_functions=24,
            packet_provider='native_vfs_open_packet', provider_calls_in_object=2,
            context_views=dict(namespace=dict(offset=0, bytes=96), packet=dict(offset=96, bytes=224),
                canonical_state=dict(offset=4512, bytes=9024), saved=dict(offset=13536, bytes=128)),
            all_packet_loans_end_before_metadata=True, readonly_packet_and_canonical_state=True,
            metadata_result_preserved_full64=True, packet_published_even_on_metadata_errno=True,
            stage_arena_unchanged=True, process_record_unchanged=True,
            packet_provider_nonzero_maps_to=-5, descriptor_open_close_operations=0,
            fixed_user_window=[0x600000, 0x601000], new_privileged_or_transport_operations=0),
        shape=shape)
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
            temporary.write_bytes(raw); temporary.replace(path)
    print(json.dumps(dict(status='PASS', checked=args.check, source_sha256=sha(source),
        abi_sha256=sha(encoded(contract)), shape=contract['shape'],
        complete_predecessor_recovered=True, native_calls=0, guest_boots=0), sort_keys=True))


if __name__ == '__main__':
    main()
