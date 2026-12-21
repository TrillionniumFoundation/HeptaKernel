#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the serialized identity-bound, single-thread accounting owner."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Accounting-owner author requires assertions")

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "tools/author_task_rusage_values.py"
BASE_SHA256 = "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
assert hashlib.sha256(BASE.read_bytes()).hexdigest() == BASE_SHA256
spec = importlib.util.spec_from_file_location("accounting_owner_text_helpers", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
Function = base.Function

MAGIC = int.from_bytes(b"HIAACO01", "little")
MASK = (1 << 64) - 1
EXPORTS = ("native_task_accounting_init", "native_task_accounting_publish",
           "native_task_accounting_snapshot")


class F(Function):
    def read(self, root, offset):
        return self.call("ao_read64", "u64", root, self.const(offset))

    def write(self, root, offset, value):
        return self.call("ao_write64", "u32", root, self.const(offset), value)

    def end(self, view):
        self.lines.append("  _ = loan.end(" + view + ")")

    def view(self, root, start, length, mutable=False):
        return self.op("borrow.mut_range" if mutable else "borrow.read_range",
                       "mutbuf" if mutable else "readbuf",
                       (root, self.const(start, "usize"), self.const(length, "usize")))

    def fail(self, label, status):
        self.block(label)
        self.ret(self.const(status & MASK))

    def nonzero(self, word):
        return self.op("compare.ge", "bool", (word, self.const(1)))


def shape(f, roots, sizes):
    base.shape(f, roots, sizes)


def config_check():
    f = F("ao_config_valid", (("config", "readbuf"),), "bool", ("read", "trap"))
    values = [f.read("config", offset) for offset in range(0, 32, 8)]
    checks = [f.op("compare.eq", "bool", (values[0], f.const(1))),
              f.nonzero(values[1]),
              f.op("compare.le", "bool", (values[1], f.const((1 << 31) - 1))),
              f.nonzero(values[2]), base.valid_page(f, values[3])]
    f.ret(f.all(checks))
    return f.finish()


def state_header():
    f = F("ao_header_valid", (("state", "readbuf"),), "bool", ("read", "trap"))
    values = [f.read("state", offset) for offset in range(0, 64, 8)]
    checks = [f.op("compare.eq", "bool", (values[0], f.const(MAGIC))),
              f.op("compare.eq", "bool", (values[1], f.const(1))),
              f.nonzero(values[2]),
              f.op("compare.le", "bool", (values[2], f.const((1 << 31) - 1))),
              f.nonzero(values[3]), f.nonzero(values[4]), base.valid_page(f, values[5]),
              f.op("compare.eq", "bool", (values[6], f.const(0))),
              f.op("compare.eq", "bool", (values[7], f.const(0)))]
    f.ret(f.all(checks))
    return f.finish()


def raw_valid():
    f = F("ao_raw_valid", (("raw", "readbuf"), ("page", "u64")), "bool", ("read", "trap"))
    f.ret(f.all((f.op("compare.eq", "bool", (f.read("raw", 0), f.const(1))),
                 f.op("compare.eq", "bool", (f.read("raw", 8), "page")))))
    return f.finish()


def state_check():
    f = F("ao_state_valid", (("state", "readbuf"),), "bool", ("read", "trap"))
    check = f.call("ao_header_valid", "bool", "state")
    f.branch(check, "raws", ("state",), "bad")
    f.block("raws", (("raw_state", "readbuf"),))
    page = f.read("raw_state", 40)
    checks = []
    for offset in (64, 152, 240):
        raw = f.view("raw_state", offset, 88)
        checks.append(f.call("ao_raw_valid", "bool", raw, page))
        f.end(raw)
    own = f.view("raw_state", 64, 88)
    thread = f.view("raw_state", 240, 88)
    checks.append(f.call("ao_equal", "bool", own, thread))
    f.end(thread)
    f.end(own)
    f.ret(f.all(checks))
    f.block("bad")
    f.ret(f.const(False, "bool"))
    return f.finish()


def admission():
    f = F("ao_admit", (("request", "readbuf"), ("state", "readbuf")), "u64", ("read", "trap"))
    version = f.op("compare.eq", "bool", (f.read("request", 0), f.const(1)))
    f.branch(version, "owner", ("request", "state"), "invalid")
    f.block("owner", (("owner_request", "readbuf"), ("owner_state", "readbuf")))
    valid = f.call("ao_state_valid", "bool", "owner_state")
    f.branch(valid, "handle", ("owner_request", "owner_state"), "internal")
    f.block("handle", (("handle_request", "readbuf"), ("handle_state", "readbuf")))
    checks = []
    for a, b in ((8, 16), (16, 24), (24, 32)):
        checks.append(f.op("compare.eq", "bool", (f.read("handle_request", a), f.read("handle_state", b))))
    f.branch(f.all(checks), "good", (), "stale")
    f.fail("good", 0)
    f.fail("invalid", -22)
    f.fail("internal", -5)
    f.fail("stale", -11)
    return f.finish()


def initialize():
    roots = (("config", "readbuf"), ("state", "mutbuf"))
    f = F(EXPORTS[0], roots)
    shape(f, roots, (32, 328))
    f.block("valid", (("vconfig", "readbuf"), ("vstate", "mutbuf")))
    ok = f.call("ao_config_valid", "bool", "vconfig")
    f.branch(ok, "empty", ("vconfig", "vstate"), "invalid")
    f.block("empty", (("econfig", "readbuf"), ("estate", "mutbuf")))
    view = f.view("estate", 0, 328)
    empty = f.call("ao_zero", "bool", view)
    f.end(view)
    f.branch(empty, "write", ("econfig", "estate"), "occupied")
    f.block("write", (("wconfig", "readbuf"), ("wstate", "mutbuf")))
    page = f.read("wconfig", 24)
    f.write("wstate", 8, f.const(1))
    f.write("wstate", 16, f.read("wconfig", 8))
    f.write("wstate", 24, f.read("wconfig", 16))
    f.write("wstate", 32, f.const(1))
    f.write("wstate", 40, page)
    for offset in (64, 152, 240):
        f.write("wstate", offset, f.const(1))
        f.write("wstate", offset + 8, page)
    f.write("wstate", 0, f.const(MAGIC))
    f.ret(f.const(0))
    f.invalid()
    f.fail("occupied", -114)
    return f.finish()


def publish():
    roots = (("request", "readbuf"), ("state", "mutbuf"))
    f = F(EXPORTS[1], roots)
    shape(f, roots, (208, 328))
    f.block("valid", (("vrequest", "readbuf"), ("vstate", "mutbuf")))
    view = f.view("vstate", 0, 328)
    status = f.call("ao_admit", "u64", "vrequest", view)
    f.end(view)
    ok = f.op("compare.eq", "bool", (status, f.const(0)))
    f.branch(ok, "headroom", ("vrequest", "vstate"), "returned", (status,))
    f.block("headroom", (("hrequest", "readbuf"), ("hstate", "mutbuf")))
    expected = f.read("hrequest", 24)
    room = f.op("compare.lt", "bool", (expected, f.const(MASK)))
    f.branch(room, "payload", ("hrequest", "hstate"), "overflow")
    f.block("payload", (("prequest", "readbuf"), ("pstate", "mutbuf")))
    view = f.view("pstate", 0, 328)
    page = f.read(view, 40)
    f.end(view)
    checks = []
    for offset in (32, 120):
        record = f.view("prequest", offset, 88)
        checks.append(f.call("ao_raw_valid", "bool", record, page))
        f.end(record)
    f.branch(f.all(checks), "commit", ("prequest", "pstate"), "invalid")
    f.block("commit", (("crequest", "readbuf"), ("cstate", "mutbuf")))
    for source, destination in ((32, 64), (120, 152), (32, 240)):
        src = f.view("crequest", source, 88)
        dst = f.view("cstate", destination, 88, True)
        f.call("ao_copy", "u32", src, dst)
        f.end(dst)
        f.end(src)
    previous = f.read("crequest", 24)
    next_revision = f.op("int.add.wrap", "u64", (previous, f.const(1)))
    f.write("cstate", 32, next_revision)
    f.ret(f.const(0))
    f.block("returned", (("status", "u64"),))
    f.ret("status")
    f.invalid()
    f.fail("overflow", -75)
    return f.finish()


def snapshot():
    roots = (("request", "readbuf"), ("state", "readbuf"), ("output", "mutbuf"))
    f = F(EXPORTS[2], roots)
    shape(f, roots, (32, 328, 264))
    f.block("valid", (("vrequest", "readbuf"), ("vstate", "readbuf"), ("voutput", "mutbuf")))
    status = f.call("ao_admit", "u64", "vrequest", "vstate")
    ok = f.op("compare.eq", "bool", (status, f.const(0)))
    f.branch(ok, "copy", ("vstate", "voutput"), "returned", (status,))
    f.block("copy", (("cstate", "readbuf"), ("coutput", "mutbuf")))
    view = f.view("cstate", 64, 264)
    f.call("ao_copy", "u32", view, "coutput")
    f.end(view)
    f.ret(f.const(0))
    f.block("returned", (("status", "u64"),))
    f.ret("status")
    f.invalid()
    return f.finish()


HELPERS = r'''fn ao_zero(root:readbuf) -> (bool) effects(read,trap) entry(start)
block start(root:readbuf)
  zero:usize = const() {"value":0}
  jump loop(root,zero)
block loop(r:readbuf,i:usize)
  n:usize = buffer.len(r)
  more:bool = compare.lt(i,n)
  branch more byte(r,i) good()
block byte(r1:readbuf,i1:usize)
  b:u8 = buffer.load(r1,i1)
  z:u8 = const() {"value":0}
  same:bool = compare.eq(b,z)
  branch same next(r1,i1) bad()
block next(r2:readbuf,i2:usize)
  one:usize = const() {"value":1}
  following:usize = int.add.wrap(i2,one)
  jump loop(r2,following)
block good()
  yes:bool = const() {"value":true}
  ret(yes)
block bad()
  no:bool = const() {"value":false}
  ret(no)
end
fn ao_equal(left:readbuf,right:readbuf) -> (bool) effects(read,trap) entry(start)
block start(left:readbuf,right:readbuf)
  zero:usize = const() {"value":0}
  jump loop(left,right,zero)
block loop(a:readbuf,b:readbuf,i:usize)
  n:usize = buffer.len(a)
  more:bool = compare.lt(i,n)
  branch more byte(a,b,i) good()
block byte(a1:readbuf,b1:readbuf,i1:usize)
  x:u8 = buffer.load(a1,i1)
  y:u8 = buffer.load(b1,i1)
  same:bool = compare.eq(x,y)
  branch same next(a1,b1,i1) bad()
block next(a2:readbuf,b2:readbuf,i2:usize)
  one:usize = const() {"value":1}
  following:usize = int.add.wrap(i2,one)
  jump loop(a2,b2,following)
block good()
  yes:bool = const() {"value":true}
  ret(yes)
block bad()
  no:bool = const() {"value":false}
  ret(no)
end
fn ao_copy(source:readbuf,destination:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(source:readbuf,destination:mutbuf)
  zero:usize = const() {"value":0}
  jump loop(source,destination,zero)
block loop(s:readbuf,d:mutbuf,i:usize)
  n:usize = buffer.len(s)
  more:bool = compare.lt(i,n)
  branch more byte(s,d,i) done()
block byte(s1:readbuf,d1:mutbuf,i1:usize)
  b:u8 = buffer.load(s1,i1)
  _ = buffer.store(d1,i1,b)
  one:usize = const() {"value":1}
  following:usize = int.add.wrap(i1,one)
  jump loop(s1,d1,following)
block done()
  status:u32 = const() {"value":0}
  ret(status)
end
'''


def render():
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("
            + ",".join(EXPORTS) + ")\n" + initialize() + publish() + snapshot()
            + config_check() + state_header() + raw_valid() + state_check()
            + admission() + HELPERS + base.HELPERS.replace("rr_", "ao_"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write-to", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    data = render().encode("ascii")
    if args.write_to:
        with args.write_to.open("xb") as stream:
            stream.write(data)
    else:
        assert args.check.read_bytes() == data, "Owner source differs from author"
    print(json.dumps(dict(status="SOURCE_TEXT_MATCH", bytes=len(data),
                         sha256=hashlib.sha256(data).hexdigest(), native_calls=0)))


if __name__ == "__main__":
    main()
