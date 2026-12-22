#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author stat/lstat with the current resident-root and leading-slash resolver.

All existing newfstatat function bodies are retained by private renaming. Only
syscall selection and the saved-register reader change; the old public owners
and their default image bindings remain unchanged.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root path-stat authoring requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_x86_vfs_newfstatat as prior

SOURCE = ROOT / 'src/x86_vfs_path_stat_root.hepta'
ABI = ROOT / 'compatibility/native-vfs-path-stat-root-abi.json'
EXPORT = 'native_vfs_path_stat_root'
PROFILE = 'hepta.hia.program.link-views.v1'
PINS = {
    'src/x86_vfs_newfstatat.hepta': 'a5f25131fc7ae9a755a32025e32e1797729cd999b4ff1680ec087f0fa14c76d4',
    'compatibility/native-vfs-newfstatat-abi.json': '35f7a838819ca381f07c0dbc8801d577bf90d59018cc2f501f03d862ad3c1f73',
    'tools/author_x86_vfs_newfstatat.py': 'b7c2275ec083f8fa2df1d796193e330ca555d8d1df542766cd98c61db63dcd90',
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()
functions, rename = prior.functions, prior.rename
encoded = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
BEFORE = b'''  number__wanted:u64 = const() {"value":262}
  number__known:bool = compare.eq(number__number_low,number__wanted)
'''
AFTER = b'''  number__stat:u64 = const() {"value":4}
  number__lstat:u64 = const() {"value":6}
  number__is_stat:bool = compare.eq(number__number_low,number__stat)
  number__is_lstat:bool = compare.eq(number__number_low,number__lstat)
  number__known:bool = bool.or(number__is_stat,number__is_lstat)
'''
REQUEST_ADAPTER = b'''fn pstr_request_at(q:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)
block start(q:readbuf,at:u64)
  fd_offset:u64 = const() {"value":24}
  is_fd:bool = compare.eq(at,fd_offset)
  branch is_fd directory() pathname(q,at)
block directory()
  cwd:u64 = const() {"value":4294967196}
  ret(cwd)
block pathname(pq:readbuf,pa:u64)
  path_offset:u64 = const() {"value":32}
  is_path:bool = compare.eq(pa,path_offset)
  branch is_path path_value(pq) output(pq,pa)
block path_value(path_q:readbuf)
  path_actual:u64 = const() {"value":24}
  path_result:u64 = call(path_q,path_actual) {"function":"pstr_raw_request_at"}
  ret(path_result)
block output(oq:readbuf,oa:u64)
  output_offset:u64 = const() {"value":40}
  is_output:bool = compare.eq(oa,output_offset)
  branch is_output output_value(oq) flags(oq,oa)
block output_value(output_q:readbuf)
  output_actual:u64 = const() {"value":32}
  output_result:u64 = call(output_q,output_actual) {"function":"pstr_raw_request_at"}
  ret(output_result)
block flags(fq:readbuf,fa:u64)
  flags_offset:u64 = const() {"value":64}
  is_flags:bool = compare.eq(fa,flags_offset)
  branch is_flags flags_value(fq) unchanged(fq,fa)
block flags_value(flags_q:readbuf)
  number_at:u64 = const() {"value":0}
  number:u64 = call(flags_q,number_at) {"function":"pstr_raw_request_at"}
  mask:u64 = const() {"value":4294967295}
  low:u64 = bit.and(number,mask)
  lstat:u64 = const() {"value":6}
  is_lstat:bool = compare.eq(low,lstat)
  nofollow:u64 = const() {"value":256}
  follow:u64 = const() {"value":0}
  flags_result:u64 = select(is_lstat,nofollow,follow)
  ret(flags_result)
block unchanged(uq:readbuf,ua:u64)
  unchanged_result:u64 = call(uq,ua) {"function":"pstr_raw_request_at"}
  ret(unchanged_result)
end
'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def name_map(source):
    names = functions(source)
    require(len(names) == 27, 'Expected the complete pinned 27-function owner')
    return {name: EXPORT if name == prior.EXPORT else 'pstr_' + name.removeprefix('nfat_')
            for name in names}


def undo(source):
    """Recover the entire pinned original; reject mutations outside the delta."""
    original = prior.SOURCE.read_bytes()
    names = name_map(original)
    header = f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({EXPORT})\n'.encode()
    require(source.startswith(header) and source.count(REQUEST_ADAPTER) == 1,
            'Expected exact root path-stat header and adapter')
    body = source[len(header):].replace(REQUEST_ADAPTER, b'', 1)
    require(body.count(AFTER) == 1 and BEFORE not in body, 'Changed syscall selection delta')
    body = body.replace(AFTER, BEFORE, 1)
    require(body.count(b'fn pstr_raw_request_at(') == 1, 'Changed original reader')
    body = body.replace(b'fn pstr_raw_request_at(', b'fn pstr_request_at(', 1)
    restored = rename(body, {new: old for old, new in names.items()})
    restored = f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({prior.EXPORT})\n'.encode() + restored
    require(restored == original, 'Root path-stat inverse differs from the pinned original')
    return restored


def compose():
    for name, expected in PINS.items():
        require(sha((ROOT / name).read_bytes()) == expected, 'Pinned input changed: ' + name)
    original, previous_contract = prior.compose()
    require(original == prior.SOURCE.read_bytes() and prior.encoded(previous_contract) == prior.ABI.read_bytes(),
            'Original newfstatat author/source/ABI do not agree')
    names = name_map(original)
    bodies = functions(original)
    require(original == f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({prior.EXPORT})\n'.encode()
            + b''.join(bodies.values()), 'Unparsed content in original owner')
    adapted = rename(b''.join(bodies.values()), names)
    require(adapted.count(BEFORE) == 1 and AFTER not in adapted, 'Unexpected original syscall selector')
    adapted = adapted.replace(BEFORE, AFTER, 1)
    require(adapted.count(b'fn pstr_request_at(') == 1, 'Unexpected original word reader')
    adapted = adapted.replace(b'fn pstr_request_at(', b'fn pstr_raw_request_at(', 1)
    source = f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({EXPORT})\n'.encode() + adapted + REQUEST_ADAPTER
    require(undo(source) == original, 'Complete inverse failed')
    available = functions(source)
    require(len(available) == 28, 'Unexpected new function inventory')
    require(set(re.findall(rb'"function":"([^"]+)"', source)) <= {name.encode() for name in available},
            'Unresolved candidate call')
    require(not any(token in source for token in (b'import ', b'x86.', b'privilege', b'atomic', b'borrow.')),
            'Candidate is outside the ordinary three-view profile')
    contract = dict(
        schema='heptakernel.native-vfs-path-stat-root-abi.v1', source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(source), profile=PROFILE, export=EXPORT,
        arguments=['q:readbuf', 'user:mutbuf', 'state:readbuf'], root_bytes=[224, 4096, 9024],
        result='u64', effect_mask=14, scalar_register_words=6, syscalls=[4, 6],
        syscall_number_low32=True, register_offsets=dict(number=0, pathname=24, output=32),
        pointer_width=64, implicit_dirfd=0xffffff9c, stat_flags=0, lstat_flags=256,
        caller_rdx_and_r10_not_flags=True, at_empty_path=False,
        fixed_root=dict(inode=3, device=1, mode=0o40755, nlink=2, size=96, blksize=4096, blocks=0),
        pathname=dict(scan_bytes=64, all_slash_length=[1, 63], leading_slashes_collapsed=True,
            empty_result=-2, null_result=-14, unterminated_result=-36, unsupported_component_result=-95),
        output=dict(bytes=144, first=0x600000, last=0x600f70,
            writes_after_complete_capture=True, rejection_preserves_all_roots=True,
            success_preserves_request_and_state=True),
        closed_graph=dict(objects=1, abi_records=1, rel32_calls=0, imports=0, ordinary_contract=1),
        expected_native_record=dict(kind=2, parameters=[6, 7, 6], result=1, effects=14,
            register_words=6, contract=1, calls=0),
        source_lineage=dict(original_source=str(prior.SOURCE.relative_to(ROOT)),
            original_sha256=sha(original), pinned_inputs=PINS,
            function_renames=dict(names, nfat_request_at='pstr_raw_request_at'),
            request_calls_adapted_through='pstr_request_at',
            complete_inverse_restores_original=True, changed_original_functions=[prior.EXPORT],
            added_functions=['pstr_request_at'], untouched_original_function_bodies=26,
            metadata_resolver_emitters_and_validation_retained=True,
            machine_code_authored_by_python=False),
        linux_reference=dict(commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', files={
            'fs/stat.c': dict(blob='e03954c36b33e1b8c73087b383f4fbc76ae011a1', lines=[510, 546]),
            'include/linux/fs.h': dict(blob='f155984f5bd04fb822033fd5003ab0d306e0cf1f', lines=[3240, 3247]),
            'fs/namei.c': dict(blob='e45e30603215d3c65cc8c7509d56c02bdc5c27b0', lines=[2578, 2595])}),
        shape=dict(functions=len(available), blocks=len(re.findall(rb'^block ', source, re.M)),
            operation_and_terminator_lines=len(re.findall(rb'^  ', source, re.M)), source_bytes=len(source)),
        runtime_integrated=False, runtime_qualified=False, native_owner_calls=0,
        full_linux_acceptance='HOLD', scope=dict(resident_namespace=True, mutable_cwd=False,
            symbolic_links=False, general_directory_traversal=False, privileged_instructions=False))
    return source, contract


def check():
    source, contract = compose()
    require(SOURCE.read_bytes() == source and ABI.read_bytes() == encoded(contract),
            'Generated candidate source or ABI differs')
    return contract


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    source, contract = compose()
    if args.check:
        check()
    else:
        for path, raw in ((SOURCE, source), (ABI, encoded(contract))):
            temporary = path.with_suffix(path.suffix + '.new')
            temporary.write_bytes(raw); temporary.replace(path)
    print(json.dumps(dict(status='PASS', source_sha256=sha(source), **contract['shape'])))


if __name__ == '__main__':
    main()
