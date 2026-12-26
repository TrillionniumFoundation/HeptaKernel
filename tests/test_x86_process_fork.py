#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create a second CPL3 task at fork and check all copied pages after exit."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
from test_x86_process import HERE, ROOT, require

SCHEMA = "heptakernel.x86-process-fork.v1"
LOCKS, SPIN, END, IDT, RETURN = 52, 0x170, 0x1EE, 0x112000, 0x400001E6
# With eight virtual ns per instruction, IRQ0 lands immediately after yield.
FIRST_RETURN = {3: 0x40000150}
SIZE, SYSCALLS, TICKS = 20712, 18, 63
CALLBACKS = [0x107A5E, 0x425000, 0x1079DE, 0x400000]
COUNTERS = {1: (2251167, 2198314), 2: (1108454, 1091340), 3: (537853, 537098)}
OBJECT = "5e8579dfcaf33bcd616027638098a5c2dd751231f3b6741ac2c4cac53e42326c"
IMAGES = {
    "wait": ([], "2d14bec67c71c8b33a83446e93374c452122c57f975ceaa51ff98a91ada1afa4"),
    "short": (["--defsym", "extent=4095"], "f84d05ed788f44c6b90de801d88162362de95921a74cf0dbc5bd5cce36e81f80"),
    "alias": (["--defsym", "same_root=1"], "423d6e45e6dd9caf67c6e17c44b6bec725b9fc3048a7ff50bd7cd85b7fda6fe2"),
}


def source():
    raw = process.source()
    # Start only A. Publish B after its writable pages and registers are ready.
    before, setup = raw.split(b"block setup(b:u64,cbptr:u64", 1)
    init, rest = setup.split(b"block configure(firstptr", 1)
    for name in ("start_b", "two", "second_task", "peer", "both", "init_b", "prior"):
        lines = init.splitlines(keepends=True)
        init = b"".join(line for line in lines if not line.startswith(b"  " + name.encode() + b":"))
        require(len(init.splitlines()) == len(lines) - 1, "startup composition")
    init = init.replace(b"bool.and(both,assigned)", b"bool.and(made,assigned)")
    init = init.replace(b"compare.eq(prior,z)", b"compare.eq(init_a,z)")
    raw = before + b"block setup(b:u64,cbptr:u64" + init + b"block configure(firstptr" + rest
    raw = raw.replace(b'  branch wait reap(f,r,id,t,ptr,nr,switch_task,exit) answer(f,r,id,t,ptr,nr,value,switch_task,exit)',
                      b'''  fork_nr:u64 = const() {"value":57}
  create:bool = compare.eq(nr,fork_nr)
  branch create clone(f,r,id,t,ptr,nr,switch_task,exit) normal(f,r,id,t,ptr,nr,value,switch_task,exit,wait)
block clone(kf:u64,kr:u64,ki:u64,kt:u64,kp:u64,kn:u64,ks:bool,ke:bool)
  child:u64 = call(kf,ki) {"function":"f18"}
  jump answer(kf,kr,ki,kt,kp,kn,child,ks,ke)
block normal(nf:u64,cr3:u64,ni:u64,nt:u64,np:u64,nn:u64,nv:u64,ns:bool,ne:bool,waiting:bool)
  branch waiting reap(nf,cr3,ni,nt,np,nn,ns,ne) answer(nf,cr3,ni,nt,np,nn,nv,ns,ne)''', 1)
    return raw + (ROOT / "src/x86_process_fork_v1.inc.hepta").read_bytes()


def fixture():
    asm = process.fixture()
    page = (HERE / "fixtures/x86_process_fork.S").read_text()
    asm = asm.replace("user_page:\n", "user_page:\n" + page, 1)
    for name in ("user_data", "user_stack", "user_data_b", "user_stack_b"):
        asm = asm.replace(name + ": .skip 4096\n", "")
    asm = asm.replace("    emit user_data,96", "    emit user_data,8192")
    asm = asm.replace("    emit user_data_b,96", "    emit user_data_b,8192")
    return asm + """.balign 4096
user_data: .skip 4096
user_stack: .skip 4096
user_data_b: .skip 4096
user_stack_b: .skip 4096
"""


def verify(raw, key, profile=None):
    impl = profile or sys.modules[__name__]
    case, shift, frames = key
    if case != "wait":
        require(raw == bytes(4096), "refusal changed arena")
        return
    neg = lambda n: (1 << 64) - n
    words = [0] * 2589
    words[0:2] = [0x23010100, 0x22000280]
    a, b, final = frames
    require((a[1], b[1]) == impl.COUNTERS[shift], "timed progress")
    def resumed(frame):
        return frame[1] + (frame[15] - 0x40000000 - impl.SPIN in (0, 8, 38))
    require(final[1] == resumed(a), "parent resume point")
    words[64:84], words[84:104] = a, b
    words[192], words[195], words[196] = impl.TICKS, neg(1), impl.SYSCALLS
    words[256:260] = impl.CALLBACKS
    if profile is not None:
        profile.check_sleep(words, resumed(a))
    calls = []
    for pid in (1, 2):
        seq = [(57, 2)] if pid == 1 else []
        seq += [(57, neg(11)), (39, pid), (186, pid), (110, pid - 1), (0x7FFFFFFF, neg(38)),
               (61, 0 if pid == 1 else neg(10)), (24, 0)]
        for number, rc in seq:
            calls += [0x400000 + pid * 4096, number, rc, 0x2010000 + pid * 256]
    calls += [0x402000, 231, 0, 0x22010200, 0x401000, 61, 2, 0x23010100,
              0x401000, 61, neg(10), 0x23010100]
    if hasattr(impl, "pipe_calls"):
        impl.pipe_calls(words, calls)
    else:
        words[288:360] = calls
    for i in range(impl.TICKS):
        task, generation = (1, 4 + i//2) if i % 2 else (2, 3 + i//2)
        words[384 + i] = generation << 24 | 1 << 16 | task << 8
    for begin, tag in ((512, 0x3A4B5C6D7E8FAA01), (1536, 0x4A5B6C7D8E9FBB02)):
        words[begin+16:begin+1024] = [tag] * 1008
    words[512:524] = [1, resumed(a), 1, 1, 1, 0, neg(38), 0, 0, 2, 0xCAFEABCD00002500, neg(10)]
    words[524:526] = [2, neg(11)]
    words[1534:1536] = [1, resumed(a)]
    words[1536:1548] = [2, resumed(b), 1, 2, 2, 1, neg(38), neg(10), 0, 0, 0xCAFEABCD33332222, 0]
    words[1548:1550] = [0, neg(11)]
    words[2558:2560] = [2, resumed(b)]
    words[2560:2564] = [1, resumed(a), 2, resumed(b)]
    words[2564:2568] = [0xFEEDCAFE11223344] * 4
    words[2568:2588] = final
    words[2588] = 0x401000
    if hasattr(impl, "check_exec"):
        impl.check_exec(words, calls)
    if hasattr(impl, "check_reuse"):
        impl.check_reuse(words, calls)
    require(raw == struct.pack("<2589Q", *words), f"process state {case} shift {shift}")


if __name__ == "__main__":
    process.main(sys.modules[__name__])
