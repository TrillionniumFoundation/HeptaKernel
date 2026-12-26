#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Park the parent on a blocking wait, then wake it from child exit."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
from test_x86_process import ROOT, require

SCHEMA = "heptakernel.x86-process-wait.v1"
LOCKS, SPIN, END, IDT, RETURN = 61, 0x170, 0x1EB, 0x113000, 0x400001E3
SIZE, SYSCALLS, TICKS = 20712, 18, 62
BLOCKING = True
CR3_OPS = 8
FIRST_RETURN = {3: 0x40000150}
COUNTERS = {1: (2180246, 2198314), 2: (1073243, 1091340), 3: (520503, 537091)}
CALLBACKS = [0x108993, 0x425000, 0x108913, 0x400000]
OBJECT = "ba8537f4c730d9bcf6d6a65d3ecd29a4e7f18da56e2ec10f0bcb912b76dc8782"
IMAGES = {
    "wait": ([], "42f93a2d67be11180d50ac4e691b58f360067dec64e009fed893c9eb58a8e2c3"),
    "short": (["--defsym", "extent=4095"], "e65d13b6f71e9bde828650e8b77efca56e0418eaf1f0d79937a006d4c9fe91bc"),
    "alias": (["--defsym", "same_root=1"], "0c385b4cc98d4a1d658c090060d76c2db1f611560c489b9d824ee97401fecdad"),
}


def source():
    raw = fork.source()
    def edit(before, after):
        nonlocal raw
        require(raw.count(before) == 1, "wait composition " + repr(before))
        raw = raw.replace(before, after)
    # The last tick resumes the parent so wait4 can actually block.
    edit(b'deadline:u64 = const() {"value":63}', b'deadline:u64 = const() {"value":62}')
    edit(b'  jump answer(wf,wr,wi,wt,wp,wn,code,ws,we)', b'''  restart:u64 = const() {"value":18446744073709551104}
  sleep:bool = compare.eq(code,restart)
  branch sleep suspend(wf,wi,wt) answer(wf,wr,wi,wt,wp,wn,code,ws,we)
block suspend(bf:u64,bi:u64,bt:u64)
  other:u64 = call(bf,bi,bt) {"function":"f19"}
  ret(other)''')
    edit(b'  mode:bool = bool.and(nonblock,ignored)', b'''  blocking:bool = compare.eq(options,z)
  valid_mode:bool = bool.or(nonblock,blocking)
  mode:bool = bool.and(valid_mode,ignored)''')
    edit(b'find(target,status,z,two)', b'find(target,status,z,two,blocking)')
    edit(b'block find(dst:u64,expected:u64,zero:u64,child:u64)',
         b'block find(dst:u64,expected:u64,zero:u64,child:u64,block_wait:bool)')
    edit(b'test(dst,expected,slot,state,consumed,zero,child)',
         b'test(dst,expected,slot,state,consumed,zero,child,block_wait)')
    edit(b'word:u64,done:u64,nil:u64,result:u64)', b'word:u64,done:u64,nil:u64,result:u64,suspendable:bool)')
    edit(b'  branch pending return_value(nil)', b'''  restart:u64 = const() {"value":18446744073709551104}
  deferred:u64 = select(suspendable,restart,nil)
  branch pending return_value(deferred)''')
    edit(b'  branch fresh dispatch(et,eo,ei) fail()', b'''  branch fresh signal(state,et,eo,ei,flag) fail()
block signal(status:u64,ticket_value:u64,operation:u64,chosen:u64,unit:u64)
  woken:u64 = call(status) {"function":"f20"}
  handled:bool = compare.eq(woken,unit)
  branch handled dispatch(ticket_value,operation,chosen) fail()''')
    start = raw.index(b'block notify(next:u64)')
    stop = raw.index(b'block done(selected:u64)', start)
    raw = raw[:start] + b'''block notify(next:u64)
  finished:u64 = call(next) {"function":"f21"}
  ret(finished)
''' + raw[stop:]
    return raw + (ROOT / "src/x86_process_wait_v1.inc.hepta").read_bytes()


def fixture():
    asm = fork.fixture()
    require(asm.count("    reap 72") == 1, "parent wait site")
    return asm.replace("    reap 72", """    movl $2,%edi
    movl $USER_DATA+80,%esi
    xorl %edx,%edx
    xorl %r10d,%r10d
    query 61,72""")


def check_sleep(words, parent_progress):
    # IRQ0 stopped with A running. A saved its syscall frame over its IRQ frame.
    ip = 0x400001C2
    words[64:84] = [1, parent_progress, 0, 0, 0x246, 0, 0, 0, 0, 2, 0x40001050,
                    0, ip, 0, 2, ip, 67, 0x246, 0x40003000, 59]
    # Same generation, first asleep without an owner, then ready without an owner.
    words[197:199] = [0x22000101, 0x22000100]


def verify(raw, key):
    fork.verify(raw, key, sys.modules[__name__])


if __name__ == "__main__":
    process.main(sys.modules[__name__])
