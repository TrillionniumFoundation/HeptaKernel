#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create RAM files with per-task umask and inode lifetime checks."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_file_lifetime as lifetime
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_file_create.inc.hepta"


def change(data, old, new):
    require(data.count(old) == 1, f"ambiguous file lifetime anchor {old[:40]}")
    return data.replace(old, new)


def compose_file_create():
    data = lifetime.compose_file_lifetime()
    require(digest(data) == "d5dce121df414c9daaff1913ef395da72c1bedc06b0662cf2ad59f876b41636d",
            "file lifetime source mismatch")
    extra = SOURCE.read_bytes()
    markers = [b"block create_legacy(", b"block create_absent(", b"fn create_route("]
    require(all(extra.count(m) == 1 for m in markers), "file creation fragments")
    a, b, c = [extra.index(m) for m in markers]
    require(0 < a < b < c, "creation fragment order")
    route, legacy, create, helpers = extra[:a], extra[a:b], extra[b:c], extra[c:]
    data = change(data, b'{"function":"detach_route"}', b'{"function":"create_route"}')
    data = change(data, b"  branch dc_captured detach_select(",
                  b"  branch dc_captured create_select(")
    data = change(data, b"block detach_select(", route + b"block detach_select(")
    data = change(data, b"  branch fits bound(u,c,fd,name,ptr,size) invalid()\n",
                  b'  co_saved:usize = const() {"value":79136}\n'
                  b'  co_full:u64 = call(c,co_saved) {"function":"uc_frame_read_frame"}\n'
                  b'  co_nr:u64 = bit.and(co_full,low)\n'
                  b'  co_how:u64 = const() {"value":437}\n'
                  b'  co_native:bool = compare.eq(co_nr,co_how)\n'
                  b'  branch co_native create_how(u,c,fd,name,ptr,size,fits) '
                  b'create_legacy(u,c,co_nr,raw,name,ptr,fd)\n'
                  b'block create_how(h_u:mutbuf,h_c:mutbuf,h_f:u64,h_n:u64,h_p:u64,h_s:u64,h_ok:bool)\n'
                  b'  branch h_ok bound(h_u,h_c,h_f,h_n,h_p,h_s) invalid()\n' + legacy)
    data = change(data, b"absent(requested)\nblock absent(want:bool)\n"
                  b"  branch want unsupported() missing()\n",
                  b"create_absent(hu,hc,hg,requested)\n" + create)
    data = change(data, b"  result:u64 = call(wu,wc,wg)",
                  b'  existing:u64 = const() {"value":2}\n'
                  b'  result:u64 = call(wu,wc,wg,existing)')
    # A new row is installed in the scratch packet first. The live name,
    # data, generation and mode are published only after a successful open.
    start = data.index(b"fn how_publish(")
    stop = data.index(b"\nend\n", start)
    body = data[start:stop]
    for label in (b"fn how_publish", b"block start"):
        body = change(body, label + b"(u:mutbuf,c:mutbuf,flags:u64)",
                      label + b"(u:mutbuf,c:mutbuf,flags:u64,slot:u64)")
    body = change(body, b"invoke(u,c,flags)", b"invoke(u,c,flags,slot)")
    body = change(body, b"block invoke(iu:mutbuf,ic:mutbuf,iflags:u64)\n",
                  b'block invoke(cu:mutbuf,cc:mutbuf,cf:u64,cs:u64)\n'
                  b'  prepared:u64 = call(cu,cc,cs) {"function":"create_packet"}\n'
                  b'  zero:u64 = const() {"value":0}\n'
                  b'  good:bool = compare.eq(prepared,zero)\n'
                  b'  branch good perform(cu,cc,cf) fail()\n'
                  b'block perform(iu:mutbuf,ic:mutbuf,iflags:u64)\n')
    return data[:start] + body + data[stop:] + helpers


def compile_file_create(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(lifetime.compile_file_lifetime(compiler)) ==
            "f3c96e4d432ac158e9dc8eed9fecdc0baf5a1def5db9f2a3e70501ae21698bb1",
            "file lifetime provider mismatch")
    return base.compile_bridge(compiler, compose_file_create())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("file-create", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
