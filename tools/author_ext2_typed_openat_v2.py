#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive parent-aware captured openat from the frozen v1 HIA component."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Source checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_ext2_typed_openat_v1 as previous

EXPORT = "native_ext2_typed_openat_v2"
PREPARE_EXPORT = "native_ext2_openat_prepare_v2"
SOURCE_REL = "src/ext2_typed_openat_v2.hepta"
ABI_REL = "compatibility/native-ext2-typed-openat-v2-abi.json"
V1_IDENTITY = {"bytes": 112963,
    "sha256": "1267725c3bedb1484295105bf75ab0a7800438a65883ae00a4c8601f392595d9",
    "git_blob": "bf511cfa012dfaff86235aca34efe3fe4beb9122"}
OLD_PARENT_BRANCH = (
    "  branch parent_root_ok loop(parent_root_im,parent_root_req,parent_root_end,"
    "parent_root_pos,parent_root_ino) unsupported()\n")
REMOVED_UNSUPPORTED = '''block unsupported()
  unsupported_value:u64 = const() {"value":18446744073709551521}
  ret(unsupported_value)
'''
NEW_PARENT_BRANCH = '''  branch parent_root_ok loop(parent_root_im,parent_root_req,parent_root_end,parent_root_pos,parent_root_ino) parent_lookup(parent_root_im,parent_root_req,parent_root_end,parent_root_pos,parent_root_ino)
block parent_lookup(parent_lookup_im:readbuf,parent_lookup_req:readbuf,parent_lookup_end:u64,parent_lookup_pos:u64,parent_lookup_ino:u64)
  parent_lookup_result:u64 = call(parent_lookup_im,parent_lookup_req,parent_lookup_ino,parent_lookup_pos) {"function":"top_parent_v2"}
  parent_lookup_limit:u64 = const() {"value":9223372036854775808}
  parent_lookup_valid:bool = compare.lt(parent_lookup_result,parent_lookup_limit)
  branch parent_lookup_valid loop(parent_lookup_im,parent_lookup_req,parent_lookup_end,parent_lookup_pos,parent_lookup_result) error(parent_lookup_result)
'''
# The sole call is reached after current-directory admission and recognition
# of the two-byte '..' component ending at start_end. Root is clamped first.
PARENT = '''fn top_parent_v2(start_image:readbuf,start_path:readbuf,start_inode:u64,start_end:u64) -> (u64) effects(read,trap) entry(start)
block start(start_image:readbuf,start_path:readbuf,start_inode:u64,start_end:u64)
  parent_current_at:u64 = call(start_image,start_inode) {"function":"dfstat1_ext2_inode_get"}
  parent_current_limit:u64 = const() {"value":9223372036854775808}
  parent_current_valid:bool = compare.lt(parent_current_at,parent_current_limit)
  branch parent_current_valid geometry(start_image,start_path,start_inode,start_end,parent_current_at) returned(parent_current_at)
block geometry(geometry_image:readbuf,geometry_path:readbuf,geometry_inode:u64,geometry_end:u64,geometry_at:u64)
  parent_geometry:u64 = call(geometry_image,geometry_at) {"function":"top_dir_geometry_v1"}
  parent_geometry_limit:u64 = const() {"value":9223372036854775808}
  parent_geometry_valid:bool = compare.lt(parent_geometry,parent_geometry_limit)
  branch parent_geometry_valid lookup(geometry_image,geometry_path,geometry_inode,geometry_end,geometry_at) returned(parent_geometry)
block lookup(lookup_image:readbuf,lookup_path:readbuf,lookup_inode:u64,lookup_end:u64,lookup_at:u64)
  parent_two:u64 = const() {"value":2}
  parent_start:u64 = int.sub.wrap(lookup_end,parent_two)
  parent_shift:u64 = const() {"value":32}
  parent_high:u64 = int.shl.checked(parent_start,parent_shift)
  parent_packed:u64 = bit.or(parent_high,parent_two)
  parent_number:u64 = call(lookup_image,lookup_path,lookup_at,parent_packed) {"function":"top_raw_dir_find"}
  parent_number_limit:u64 = const() {"value":9223372036854775808}
  parent_number_valid:bool = compare.lt(parent_number,parent_number_limit)
  branch parent_number_valid distinct(lookup_image,lookup_inode,parent_number) returned(parent_number)
block distinct(distinct_image:readbuf,distinct_current:u64,distinct_parent:u64)
  parent_distinct:bool = compare.ne(distinct_current,distinct_parent)
  branch parent_distinct admit(distinct_image,distinct_parent) bad()
block admit(admit_image:readbuf,admit_parent:u64)
  parent_at:u64 = call(admit_image,admit_parent) {"function":"dfstat1_ext2_inode_get"}
  parent_admit_limit:u64 = const() {"value":9223372036854775808}
  parent_admitted:bool = compare.lt(parent_at,parent_admit_limit)
  branch parent_admitted kind(admit_image,admit_parent,parent_at) returned(parent_at)
block kind(kind_image:readbuf,kind_parent:u64,kind_at:u64)
  parent_mode:u64 = call(kind_image,kind_at) {"function":"dfstat1_ext2_r16"}
  parent_type_mask:u64 = const() {"value":61440}
  parent_type:u64 = bit.and(parent_mode,parent_type_mask)
  parent_directory:u64 = const() {"value":16384}
  parent_is_directory:bool = compare.eq(parent_type,parent_directory)
  branch parent_is_directory returned(kind_parent) notdir()
block returned(returned_value:u64)
  ret(returned_value)
block bad()
  parent_bad:u64 = const() {"value":18446744073709551611}
  ret(parent_bad)
block notdir()
  parent_notdir:u64 = const() {"value":18446744073709551596}
  ret(parent_notdir)
end
'''

def derive_source(inputs):
    original = previous.derive_source(inputs)
    previous.require(previous.identity(original) == V1_IDENTITY, "Frozen v1 source changed")
    text = previous.replace_once(original.decode(), "exports(" + previous.EXPORT + ")",
                                 "exports(" + EXPORT + ")")
    text = previous.replace_once(text, "fn " + previous.EXPORT + "(", "fn " + EXPORT + "(")
    text = previous.replace_once(text, OLD_PARENT_BRANCH, NEW_PARENT_BRANCH)
    resolver = previous.functions(text)["top_resolve_at_v1"]
    text = previous.replace_once(text, resolver,
        previous.replace_once(resolver, REMOVED_UNSUPPORTED, ""))
    result = (text + PARENT).encode()
    inverse_report(result, inputs)
    previous.module_capacity(result.decode(), inputs)
    return result

def inverse_report(source, inputs):
    text = source.decode() if isinstance(source, bytes) else source
    previous.require(text.endswith(PARENT), "Complete parent helper differs")
    restored = previous.replace_once(text[:-len(PARENT)], NEW_PARENT_BRANCH, OLD_PARENT_BRANCH)
    resolver = previous.functions(restored)["top_resolve_at_v1"]
    restored = previous.replace_once(restored, resolver, previous.replace_once(resolver,
        "block done(done_ino:u64)\n", REMOVED_UNSUPPORTED + "block done(done_ino:u64)\n"))
    restored = previous.replace_once(restored, "fn " + EXPORT + "(", "fn " + previous.EXPORT + "(")
    restored = previous.replace_once(restored, "exports(" + EXPORT + ")",
                                     "exports(" + previous.EXPORT + ")")
    original = previous.derive_source(inputs)
    previous.require(restored.encode() == original, "Whole v1 inverse differs")
    old, new = previous.functions(original.decode()), previous.functions(text)
    retained = {name: previous.identity(body.encode()) for name, body in old.items()
                if name not in (previous.EXPORT, "top_resolve_at_v1")}
    previous.require(all(new[name] == old[name] for name in retained), "Retained helper differs")
    previous.require(len(new) == len(old) + 1, "Unexpected function addition")
    previous.require(previous.calls(text) - set(new) == {previous.IMPORT}, "Import closure changed")
    return dict(complete_v1_inverse=True, frozen_v1=V1_IDENTITY,
                retained_complete_functions=retained, changed_function="top_resolve_at_v1",
                added_function="top_parent_v2", source_functions=len(new),
                removed_newly_unreachable_unsupported_block=True)

def preparation_source(inputs):
    """Closed native projection with complete production preparation bodies.

    It includes original FD/context/flag/path admission and has no imported
    publication provider. Only the entry symbol changes; this is not a model.
    """
    production = derive_source(inputs).decode()
    selected, external = previous.closure(previous.functions(production), ("top_prepare_v1",))
    previous.require(not external, "Preparation is not closed")
    header = production.splitlines()[0] + "\nexports(" + PREPARE_EXPORT + ")\n"
    body = previous.replace_once("".join(selected.values()), "fn top_prepare_v1(",
                                  "fn " + PREPARE_EXPORT + "(")
    result = (header + body).encode()
    previous.module_capacity(result.decode(), inputs)
    return result

def abi_document(inputs):
    source = derive_source(inputs)
    abi = copy.deepcopy(previous.abi_document(inputs))
    abi.update(schema="heptakernel.native-ext2-typed-openat-v2-abi.v1",
               export=EXPORT, exports=[EXPORT],
               source=dict(path=SOURCE_REL, **previous.identity(source)),
               derivation=inverse_report(source, inputs),
               ordinary_payload_capacity=previous.module_capacity(source.decode(), inputs))
    abi["components"].pop("dotdot_nonroot_errno")
    abi["components"].update(nonroot_parent_chain_implemented=True,
        dotdot_nonroot="Full immutable ext2 '..' scan, allocated inode admission and directory type",
        missing_parent_errno=-2, malformed_parent_metadata_errno=-5,
        nondirectory_parent_errno=-20, self_parent_outside_root_errno=-5,
        parent_inode_admission_errors_preserved=True, parent_dirent_type_is_not_authority=True)
    abi["order"][8] = ("per component current inode/type, length, logical dot/root clamp, "
                       "then complete ordinary or parent-name scan and parent inode/type admission")
    abi["excluded"][0] = "Mount transitions, rename, path races and mutable directory ancestry"
    abi["preconditions"].append(
        "Single mountless immutable ext2 hierarchy; nonroot '..' records provide its parent relation.")
    abi["preparation_projection"] = dict(export=PREPARE_EXPORT,
        source=previous.identity(preparation_source(inputs)), production_function="top_prepare_v1",
        complete_function_bodies=True, only_entry_symbol_renamed=True, no_imports=True,
        result="(kind << 32) | inode, or unchanged negative errno", all_input_buffers_preserved=True)
    return abi

def abi_bytes(inputs):
    return (json.dumps(abi_document(inputs), indent=2, sort_keys=True) + "\n").encode()

def source_paths():
    return sorted(set(previous.source_paths()) | {ROOT / SOURCE_REL, ROOT / ABI_REL,
        Path(__file__).resolve(), ROOT / "tests/ext2_typed_openat_v2_reference.py",
        ROOT / "tests/ext2_typed_openat_v2_cases.py", ROOT / "tests/test_ext2_typed_openat_v2.py",
        ROOT / "tests/run_ext2_typed_openat_v2_native.py"}, key=str)

def check():
    inputs = previous.read_inputs()
    source = derive_source(inputs)
    previous.require((ROOT / SOURCE_REL).read_bytes() == source, "v2 source differs")
    previous.require((ROOT / ABI_REL).read_bytes() == abi_bytes(inputs), "v2 ABI differs")
    return dict(status="SOURCE_PASS", source=previous.identity(source),
                preparation=previous.identity(preparation_source(inputs)),
                **inverse_report(source, inputs),
                capacity=previous.module_capacity(source.decode(), inputs),
                new_native_calls=0, new_guests=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    previous.require(not (args.write and args.check), "Choose write or check")
    if args.write:
        inputs = previous.read_inputs()
        (ROOT / SOURCE_REL).write_bytes(derive_source(inputs))
        (ROOT / ABI_REL).write_bytes(abi_bytes(inputs))
    report = check()
    print(json.dumps({key: value for key, value in report.items()
                      if key != "retained_complete_functions"}, sort_keys=True))

if __name__ == "__main__":
    main()
