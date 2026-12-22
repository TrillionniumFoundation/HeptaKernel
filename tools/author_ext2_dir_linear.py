#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the bounded directory linearizer from unchanged ext2 helper bodies."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/ext2_readonly.hepta"
TARGET = ROOT / "src/ext2_dir_linear.hepta"
BASE_BYTES = 57666
BASE_SHA256 = "e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6"
SEEDS = {"r64", "super_validate", "inode_get", "file_size", "block_size", "map_block", "read_copy"}
EXPECTED_HELPERS = ["r16", "r32", "r64", "div32", "block_size", "inode_size", "super_validate",
                    "inode_get", "file_size", "block_get", "map_block", "read_copy"]
ENTRY = "fn native_ext2_dir_linear(image:readbuf,request:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(image:readbuf,request:readbuf,output:mutbuf)\n  request_size:usize = buffer.len(request)\n  request_expected:usize = const() {\"value\":8}\n  request_valid:bool = compare.eq(request_size,request_expected)\n  branch request_valid filesystem(image,request,output) invalid()\nblock filesystem(filesystem_im:readbuf,filesystem_req:readbuf,filesystem_out:mutbuf)\n  filesystem_code:u64 = call(filesystem_im) {\"function\":\"edl_super_validate\"}\n  filesystem_sign:u64 = const() {\"value\":9223372036854775808}\n  filesystem_valid:bool = compare.lt(filesystem_code,filesystem_sign)\n  branch filesystem_valid inode(filesystem_im,filesystem_req,filesystem_out) error(filesystem_code)\nblock inode(inode_im:readbuf,inode_req:readbuf,inode_out:mutbuf)\n  inode_zero:u64 = const() {\"value\":0}\n  inode_number:u64 = call(inode_req,inode_zero) {\"function\":\"edl_r64\"}\n  inode_at:u64 = call(inode_im,inode_number) {\"function\":\"edl_inode_get\"}\n  inode_sign:u64 = const() {\"value\":9223372036854775808}\n  inode_valid:bool = compare.lt(inode_at,inode_sign)\n  branch inode_valid kind(inode_im,inode_out,inode_at) error(inode_at)\nblock kind(kind_im:readbuf,kind_out:mutbuf,kind_at:u64)\n  kind_mode:u64 = call(kind_im,kind_at) {\"function\":\"edl_r16\"}\n  kind_mask:u64 = const() {\"value\":61440}\n  kind_type:u64 = bit.and(kind_mode,kind_mask)\n  kind_directory:u64 = const() {\"value\":16384}\n  kind_valid:bool = compare.eq(kind_type,kind_directory)\n  branch kind_valid size(kind_im,kind_out,kind_at) notdir()\nblock size(size_im:readbuf,size_out:mutbuf,size_at:u64)\n  size_value:u64 = call(size_im,size_at) {\"function\":\"edl_file_size\"}\n  size_limit:u64 = const() {\"value\":1048576}\n  size_bounded:bool = compare.le(size_value,size_limit)\n  branch size_bounded geometry(size_im,size_out,size_at,size_value) unsupported()\nblock geometry(geometry_im:readbuf,geometry_out:mutbuf,geometry_at:u64,geometry_size:u64)\n  geometry_block:u64 = call(geometry_im) {\"function\":\"edl_block_size\"}\n  geometry_one:u64 = const() {\"value\":1}\n  geometry_mask:u64 = int.sub.wrap(geometry_block,geometry_one)\n  geometry_remainder:u64 = bit.and(geometry_size,geometry_mask)\n  geometry_zero:u64 = const() {\"value\":0}\n  geometry_aligned:bool = compare.eq(geometry_remainder,geometry_zero)\n  geometry_nonempty:bool = compare.gt(geometry_size,geometry_zero)\n  geometry_blocks_at:u64 = const() {\"value\":1028}\n  geometry_blocks:u64 = call(geometry_im,geometry_blocks_at) {\"function\":\"edl_r32\"}\n  geometry_volume:u64 = int.mul.wrap(geometry_blocks,geometry_block)\n  geometry_within_volume:bool = compare.le(geometry_size,geometry_volume)\n  geometry_shape:bool = bool.and(geometry_aligned,geometry_nonempty)\n  geometry_valid:bool = bool.and(geometry_shape,geometry_within_volume)\n  branch geometry_valid capacity(geometry_im,geometry_out,geometry_at,geometry_size) bad()\nblock capacity(capacity_im:readbuf,capacity_out:mutbuf,capacity_at:u64,capacity_size:u64)\n  capacity_length:usize = buffer.len(capacity_out)\n  capacity_bytes:u64 = int.cast(capacity_length) {\"mode\":\"wrap\"}\n  capacity_valid:bool = compare.ge(capacity_bytes,capacity_size)\n  branch capacity_valid count(capacity_im,capacity_out,capacity_at,capacity_size) invalid()\nblock count(count_im:readbuf,count_out:mutbuf,count_at:u64,count_size:u64)\n  count_log_at:u64 = const() {\"value\":1048}\n  count_log:u64 = call(count_im,count_log_at) {\"function\":\"edl_r32\"}\n  count_ten:u64 = const() {\"value\":10}\n  count_shift:u64 = int.add.wrap(count_ten,count_log)\n  count_blocks:u64 = int.shr.checked(count_size,count_shift)\n  count_zero:u64 = const() {\"value\":0}\n  jump preflight(count_im,count_out,count_at,count_size,count_blocks,count_zero)\nblock preflight(preflight_im:readbuf,preflight_out:mutbuf,preflight_at:u64,preflight_size:u64,preflight_blocks:u64,preflight_index:u64)\n  preflight_more:bool = compare.lt(preflight_index,preflight_blocks)\n  branch preflight_more map(preflight_im,preflight_out,preflight_at,preflight_size,preflight_blocks,preflight_index) copy(preflight_im,preflight_out,preflight_at,preflight_size)\nblock map(map_im:readbuf,map_out:mutbuf,map_at:u64,map_size:u64,map_blocks:u64,map_index:u64)\n  map_physical:u64 = call(map_im,map_at,map_index) {\"function\":\"edl_map_block\"}\n  map_sign:u64 = const() {\"value\":9223372036854775808}\n  map_valid:bool = compare.lt(map_physical,map_sign)\n  branch map_valid nonzero(map_im,map_out,map_at,map_size,map_blocks,map_index,map_physical) error(map_physical)\nblock nonzero(nonzero_im:readbuf,nonzero_out:mutbuf,nonzero_at:u64,nonzero_size:u64,nonzero_blocks:u64,nonzero_index:u64,nonzero_physical:u64)\n  nonzero_zero:u64 = const() {\"value\":0}\n  nonzero_valid:bool = compare.ne(nonzero_physical,nonzero_zero)\n  nonzero_one:u64 = const() {\"value\":1}\n  nonzero_next:u64 = int.add.wrap(nonzero_index,nonzero_one)\n  branch nonzero_valid preflight(nonzero_im,nonzero_out,nonzero_at,nonzero_size,nonzero_blocks,nonzero_next) bad()\nblock copy(copy_im:readbuf,copy_out:mutbuf,copy_at:u64,copy_size:u64)\n  copy_zero:u64 = const() {\"value\":0}\n  copy_result:u64 = call(copy_im,copy_out,copy_at,copy_zero,copy_size) {\"function\":\"edl_read_copy\"}\n  ret(copy_result)\nblock error(error_value:u64)\n  ret(error_value)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nblock notdir()\n  notdir_value:u64 = const() {\"value\":18446744073709551596}\n  ret(notdir_value)\nblock bad()\n  bad_value:u64 = const() {\"value\":18446744073709551611}\n  ret(bad_value)\nblock unsupported()\n  unsupported_value:u64 = const() {\"value\":18446744073709551521}\n  ret(unsupported_value)\nend\n"
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def build(original):
    if len(original) != BASE_BYTES or digest(original) != BASE_SHA256:
        raise ValueError("Original ext2 source differs from the complete pinned bytes")
    text = original.decode("utf-8")
    matches = list(re.finditer(r"^fn ([A-Za-z0-9_]+)\(.*?^end\n", text, re.M | re.S))
    functions = {m.group(1): m.group(0) for m in matches}
    if len(matches) != len(functions) or len(functions) != 19:
        raise ValueError("Original function inventory changed")
    needed = set(SEEDS)
    while True:
        calls = {call for name in needed for call in re.findall(r'"function":"([A-Za-z0-9_]+)"', functions[name])}
        if not calls <= functions.keys():
            raise ValueError("Helper closure contains an unresolved function")
        if calls <= needed:
            break
        needed |= calls
    selected = [name for name in functions if name in needed]
    if selected != EXPECTED_HELPERS:
        raise ValueError("Original helper closure changed")
    renamed = []
    rows = []
    for name in selected:
        body = functions[name]
        transformed = body.replace("fn " + name + "(", "fn edl_" + name + "(", 1)
        for callee in selected:
            transformed = transformed.replace('"function":"' + callee + '"', '"function":"edl_' + callee + '"')
        inverse = transformed.replace("fn edl_" + name + "(", "fn " + name + "(", 1)
        for callee in selected:
            inverse = inverse.replace('"function":"edl_' + callee + '"', '"function":"' + callee + '"')
        if inverse != body:
            raise ValueError("The inverse must recover each complete original helper")
        renamed.append(transformed)
        rows.append(dict(name=name, original_bytes=len(body.encode()), original_sha256=digest(body.encode()),
                         renamed_bytes=len(transformed.encode()), renamed_sha256=digest(transformed.encode()),
                         complete_inverse_match=True))
    result = ("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
              "exports(native_ext2_dir_linear)\n" + ENTRY + "".join(renamed)).encode()
    defined = re.findall(rb"^fn ([A-Za-z0-9_]+)\(", result, re.M)
    called = set(re.findall(rb'"function":"([A-Za-z0-9_]+)"', result))
    if len(defined) != 13 or len(set(defined)) != len(defined) or not called <= set(defined):
        raise ValueError("The generated HIA function closure is incomplete")
    return result, dict(schema="heptakernel.ext2-dir-linear-authorship.v1",
        original=dict(path=str(SOURCE), bytes=len(original), sha256=digest(original)),
        helpers=rows, functions=len(defined), exports=["native_ext2_dir_linear"],
        new_entry_bytes=len(ENTRY.encode()), source_bytes=len(result), source_sha256=digest(result),
        helper_semantics_modified=False, native_compilations=0, native_calls=0, guest_executions=0)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    source, report = build(SOURCE.read_bytes())
    if args.write:
        TARGET.write_bytes(source)
    elif not TARGET.is_file() or TARGET.read_bytes() != source:
        raise SystemExit("Generated directory linearizer differs; run this author with --write")
    report["source_exact"] = TARGET.read_bytes() == source
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
if __name__ == "__main__":
    main()
