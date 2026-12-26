#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Attach mutable regular-file modes to existing inode identities."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_access as access
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_file_modes.inc.hepta"


def change(data, old, new):
    require(data.count(old) == 1, f"ambiguous file-mode anchor {old[:50]}")
    return data.replace(old, new)


def cut(data, start, stop, replacement):
    require(data.count(start) == 1, "file-mode range drift")
    begin = data.index(start)
    limit = data.index(b"\nend\n", begin)
    require(data.count(stop, begin, limit) == 1, "file-mode endpoint drift")
    return data[:begin] + replacement + data[data.index(stop, begin, limit):]


def compose_file_modes():
    source = access.compose_access()
    require(digest(source) == "b56572297ceaff6762c379cbb98ca9aed4c6d6ab4513883ed2878d6cd1864180",
            "unexpected access provider")
    data = SOURCE.read_bytes()
    markers = [b"fn file_route(", b"block fm_access_descriptor(",
               b"block fm_chmod_name(", b"block fm_truncate_guard("]
    require(all(data.count(m) == 1 for m in markers), "file mode fragments")
    starts = [0, *(data.index(m) for m in markers), len(data)]
    require(starts == sorted(starts), "fragment order")
    route, helpers, checks, setters, guard = [
        data[a:b] for a, b in zip(starts, starts[1:])]
    source = change(source, b'{"function":"access_route"}', b'{"function":"file_route"}')
    source = change(source, b"  branch dc_captured access_select(",
                    b"  branch dc_captured file_select(")
    source = change(source, b"block access_select(", route + b"block access_select(")
    source = change(source, b"  branch route_v478 path_open_select(",
                    b"  branch route_v478 file_stage_open(")
    source = change(source, b"  branch regular inode(lc,ls,ln) error(refusal)",
                    b"  branch regular fm_truncate_guard(lc,ls,ln) error(refusal)\n" +
                    guard.rstrip())
    # The descriptor and path access checks now use the same inode as chmod.
    source = cut(source, b"block descriptor(dc:mutbuf,df:u64,dm:u64,de:bool)",
                 b"block path_start(su:mutbuf,sc:mutbuf,sp:u64,sm:u64,sf:u64)", checks)
    source = change(source, b"descriptor(bc,bf,bm,direct)", b"fm_access_descriptor(bc,bf,bm,direct)")
    source = change(source, b"descriptor(nc,nf,nm,not_empty)", b"fm_access_descriptor(nc,nf,nm,not_empty)")
    source = change(source, b"directory(tc,row,tm) file(tm)",
                    b"directory(tc,row,tm) fm_access_name(tc,ts,tm)")
    source = cut(source, b"block file(file_mode:u64)", b"block check(have:u64,need:u64)", b"")
    source = change(source, b'block internal()\n  eio:u64 = const() {"value":18446744073709551611}\n'
                    b'  ret(eio)\nblock denied()', b"block denied()")
    source = change(source, b"descriptor(fc,ff,fg,root)", b"fm_chmod_empty(fc,ff,fm,fg,root)")
    source = cut(source, b"block descriptor(dc:mutbuf,df:u64,dg:u64,dr:bool)",
                 b"block named(nu:mutbuf,nc:mutbuf,np:u64,nm:u64,nf:u64,ns:bool)\n"
                 b"  not_empty:bool = const() {\"value\":false}\n"
                 b"  branch ns path_start(nu,nc,np,nm,nf) relative(", setters)
    source = change(source, b"publish(tc,row,tm) unsupported()",
                    b"publish(tc,row,tm) fm_chmod_name(tc,ts,tm)")
    # Patch successful ordinary and staged metadata before it reaches the caller.
    source = change(source, b"  route_v96:usize = const()",
                    b'  fm_nr_at:usize = const() {"value":112}\n'
                    b'  fm_original:u64 = call(ucb_legacy_lraw,fm_nr_at) {"function":"uc_frame_read_frame"}\n'
                    b'  route_v96:usize = const()')
    source = change(source, b"  ret(route_v99)\n",
                    b'  fm_final:u32 = call(ucb_legacy_lraw,ucb_legacy_luser,ucb_legacy_lcontext,'
                    b'fm_original,route_v99) {"function":"file_sync_legacy"}\n  ret(fm_final)\n')
    first = source.index(b"fn native_disk_init_usercopy_frame(")
    last = source.index(b"\nend\n", first)
    head, source, tail = source[:first], source[first:last], source[last:]
    for value, point, context in (
            (373, 374, b"ucb_stat_stage_stat_context"),
            (582, 583, b"ucb_path_metadata_path_context")):
        name = f"route_v{value}".encode()
        anchor = f"  route_v{point}:usize = const()".encode()
        source = change(source, b"  " + name + b":u64 = call(", b"  fm_" + name + b":u64 = call(")
        source = change(source, anchor, b"  " + name + b":u64 = call(" + context +
                        b",fm_" + name + b') {"function":"file_sync_stage"}\n' + anchor)
    return head + source + tail + helpers


def compile_file_modes(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(access.compile_access(compiler)) ==
            "6c338a3a04347bfa8397160c5f9e7e4ced1f55c2269d8e6a3c669ce0143af21e",
            "access provider mismatch")
    return base.compile_bridge(compiler, compose_file_modes())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("file-modes", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
