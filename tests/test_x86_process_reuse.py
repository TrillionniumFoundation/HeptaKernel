#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse a retired scheduling slot after collection without reusing PID or owner generation."""
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
import test_x86_process_wait as wait
from test_x86_process import HERE, ROOT, require

SCHEMA = "heptakernel.x86-process-reuse.v1"
LOCKS, SPIN, END, IDT, RETURN = 76, 0x170, 0x3E3, 0x113000, 0x400003DB
SIZE, SYSCALLS, TICKS, SWITCHES, REAPS = 20712, 30, 62, 70, 3
BLOCKING, CR3_OPS = True, 8
FIRST_RETURN = {3: 0x40000150}
COUNTERS = {1: (2179099, 2198314), 2: (1072095, 1091340), 3: (520503, 535944)}
CALLBACKS = [0x1095FA, 0x425000, 0x10957A, 0x400000]
OBJECT = "d658aee7a31da5f1d18cc1755a207aa79824f81489d0df6e0468a6accde372d1"
IMAGES = {
    "wait": ([], "3fb1c504d95dace2fcd834693dd6e186447c2264e37f70b55c50566065d51a34"),
    "short": (["--defsym", "extent=4095"], "a46733e2705adf6bfa990f77bbe44de974765e0c32139b553c54332e53fd89b5"),
    "alias": (["--defsym", "same_root=1"], "983957aa0d94016559079a07aab5b40e3bfc9eb1c1264fdfbf2ef70276eb273e"),
}


def source():
    raw = wait.source()
    def edit(before, after):
        nonlocal raw
        require(raw.count(before) == 1, "child lifetime composition " + repr(before))
        raw = raw.replace(before, after)
    edit(b'  free:bool = compare.eq(second,zero)', b'''  allowed:u64 = call(second) {"function":"f22"}
  free:bool = compare.eq(allowed,one)''')
    edit(b'  old:u64 = x86.atomic.cmpxchg64(dst,nil,value)\n  empty:bool = compare.eq(old,nil)', b'''  dirty:u64 = x86.atomic.cmpxchg64(dst,nil,nil)
  old:u64 = x86.atomic.cmpxchg64(dst,dirty,value)
  empty:bool = compare.eq(old,dirty)''')
    a = raw.index(b'block publish()', raw.index(b'fn f18('))
    b = raw.index(b'block again()', a)
    raw = raw[:a] + b'''block publish()
  reset:u64 = const() {"value":0}
  new_pid:u64 = call(reset) {"function":"f23"}
  ret(new_pid)
''' + raw[b:]
    edit(b'  result:u64 = select(self,id,enosys)', b'''  tag:u64 = const() {"value":4195904}
  parent_id:u64 = const() {"value":1}
  parent_task:bool = compare.eq(id,parent_id)
  child_pid:u64 = x86.atomic.cmpxchg64(tag,z,z)
  self_id:u64 = select(parent_task,id,child_pid)
  result:u64 = select(self,self_id,enosys)''')
    edit(b'  two:u64 = const() {"value":2}\n  status:u64', b'''  pid_slot:u64 = const() {"value":4195904}
  two:u64 = x86.atomic.cmpxchg64(pid_slot,z,z)
  status:u64''')
    edit(b'  supported:bool = bool.and(mode,only_child)\n  branch supported find(target,status,z,two,blocking) unsupported()', b'''  exists:bool = compare.ne(two,z)
  match:bool = bool.and(only_child,exists)
  branch mode select_child(target,status,z,two,blocking,match) unsupported()
block select_child(cp:u64,cs:u64,cz:u64,ci:u64,cb:bool,live:bool)
  branch live find(cp,cs,cz,ci,cb) no_child()''')
    edit(b'  limit:u64 = const() {"value":24}', b'  limit:u64 = const() {"value":30}')
    edit(b'  begin:u64 = const() {"value":4196608}', b'  begin:u64 = const() {"value":4196416}')
    return raw + (ROOT / "src/x86_process_reuse_v1.inc.hepta").read_bytes()


def fixture():
    asm = wait.fixture()
    page = (HERE / "fixtures/x86_process_reuse.S").read_text()
    require(asm.count("    reap 88") == 1, "wait site")
    return asm.replace("    reap 88", page + "    reap 88")


def check_sleep(words, parent_progress):
    # The last select is for slot 2 again. Its user PID and ticket have advanced.
    words[0:2] = [0x25010100, 0x24000280]
    for start, arg, ip, rc in ((64, 4, 0x4000033B, 4), (84, 3, 0x400002E6, 0)):
        words[start:start+20] = [1, parent_progress, 0, 0, 0x246, 0, 0, 0, 0, arg,
                                 0x40001050, 0, ip, 0, rc, ip, 67, 0x246, 0x40003000, 59]
    words[197:199] = [0x24000101, 0x24000100]
    words[200] = 4


def check_reuse(words, calls):
    def row(slot, nr, result, generation):
        ticket = generation << 24 | 0x10000 | slot << 8
        return [0x400000 + 4096 * slot, nr, result % (1 << 64), ticket]
    rows = calls[:-4]
    for pid in (3, 4):
        generation = 0x20 + pid
        rows += row(1, 57, pid, generation)
        rows += row(1, 57, -11, generation)
        rows += row(1, 61, -10, generation)
        rows += row(2, 39, pid, generation)
        rows += row(2, 231, 0, generation)
        rows += row(1, 61, pid, generation + 1)
    rows += row(1, 61, -10, 0x25)
    require(len(rows) == 120, "lifetime trace extent")
    words[264:384] = rows
    words[514] = 0
    words[522] = 0xCAFEABCD00003300
    words[526] = words[1533] = 4
    # The last fork must replace both stale pages. Only the child's
    # witness words, private wake marker and earlier wait status differ.
    words[1536:2560] = words[512:1536]
    words[1538] = 1
    words[1546] = 0xCAFEABCD00002C00
    words[1547] = 0
    words[1550] = words[2557] = (1 << 64) - 1
    words[2562:2564] = words[2560:2562]


def reuse_reference():
    history = []
    for index, code in enumerate((0x25, 44, 51), 2):
        pages = bytearray([index]) * 8192
        pid = os.fork()
        if not pid:
            pages[112] = pages[-24] = 255
            os._exit(code)
        waited, status = os.waitpid(pid, 0)
        require((waited, status) == (pid, code << 8) and pages == bytes([index]) * 8192,
                "Linux fork copy or wait status")
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            history.append(status)
        else:
            raise ValueError("Linux allowed another reap")
    return history


def verify(raw, key):
    fork.verify(raw, key, sys.modules[__name__])


if __name__ == "__main__":
    process.main(sys.modules[__name__])
