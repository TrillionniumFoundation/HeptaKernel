#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise inherited nonblocking pipe endpoints with two live CPL3 tasks."""
import errno
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
import test_x86_process_wait as wait
from test_x86_process import HERE, ROOT, require

SCHEMA = "heptakernel.x86-process-pipe.v1"
LOCKS, SPIN, END, IDT, RETURN = 82, 0x280, 0x393, 0x114000, 0x4000038B
SIZE, SYSCALLS, TICKS = 20712, 29, 62
BLOCKING = True
CR3_OPS = 8
FIRST_RETURN = {3: 0x40000260}
COUNTERS = {1: (2178941, 2198314), 2: (1071937, 1091340), 3: (520503, 535785)}
CALLBACKS = [0x10A95E, 0x425000, 0x10A8DE, 0x400000]
PAYLOAD = 0x1234ABCD85FEDCBA
OBJECT = "826d62e9e32e6d4fe4a6dba037b123f91f64378f7b36fec419fd2d8d684dbbb2"
IMAGES = {
    "wait": ([], "9a804ac09a357d54d27474f8af0b30aa5d6a50fc4556335cd819e1a8f975bc9e"),
    "short": (["--defsym", "extent=4095"], "2472669968e9a76b2310c6eb0a749c495f4069569281e3621090c99e331e79fe"),
    "alias": (["--defsym", "same_root=1"], "1e30a8a9fa018abe0ebc45f8ebaff4bf712eeb1c2648a8fea2f23cf4d80dc6bd"),
}


def source():
    raw = wait.source()
    def edit(before, after):
        nonlocal raw
        require(raw.count(before) == 1, "pipe composition " + repr(before))
        raw = raw.replace(before, after)
    edit(b'  limit:u64 = const() {"value":24}', b'  limit:u64 = const() {"value":30}')
    edit(b'  begin:u64 = const() {"value":4196608}', b'  begin:u64 = const() {"value":4196416}')
    edit(b'  branch create clone(f,r,id,t,ptr,nr,switch_task,exit) normal(f,r,id,t,ptr,nr,value,switch_task,exit,wait)',
         b'''  pipe_nr:u64 = const() {"value":293}
  close_nr:u64 = const() {"value":3}
  write_nr:u64 = const() {"value":1}
  pipe_call:bool = compare.eq(nr,pipe_nr)
  close_call:bool = compare.eq(nr,close_nr)
  data_call:bool = compare.le(nr,write_nr)
  manage:bool = bool.or(pipe_call,close_call)
  io:bool = bool.or(manage,data_call)
  branch io pipe_io(f,r,id,t,ptr,nr,switch_task,exit) no_io(f,r,id,t,ptr,nr,value,switch_task,exit,wait,create)
block pipe_io(rf0:u64,rr0:u64,ri0:u64,rt0:u64,rp0:u64,rn0:u64,rs0:bool,re0:bool)
  pipe_result:u64 = call(rf0,ri0,rn0) {"function":"f22"}
  jump answer(rf0,rr0,ri0,rt0,rp0,rn0,pipe_result,rs0,re0)
block no_io(f0p:u64,r0p:u64,i0p:u64,t0p:u64,p0p:u64,n0p:u64,v0p:u64,s0p:bool,e0p:bool,w0p:bool,k0p:bool)
  branch k0p clone(f0p,r0p,i0p,t0p,p0p,n0p,s0p,e0p) normal(f0p,r0p,i0p,t0p,p0p,n0p,v0p,s0p,e0p,w0p)''')
    edit(b'  branch valid publish() bad()', b'''  branch valid inherit(cz) bad()
block inherit(none:u64)
  descriptors:u64 = const() {"value":4195904}
  inherited:u64 = const() {"value":4195912}
  original:u64 = x86.atomic.cmpxchg64(descriptors,none,none)
  previous:u64 = x86.atomic.cmpxchg64(inherited,none,original)
  available:bool = compare.eq(previous,none)
  branch available publish() bad()''')
    edit(b'  old:u64 = x86.atomic.cmpxchg64(status_slot,z,state)', b'''  descriptors:u64 = const() {"value":4195912}
  remaining:u64 = x86.atomic.cmpxchg64(descriptors,z,z)
  released_fds:u64 = x86.atomic.cmpxchg64(descriptors,remaining,z)
  dropped:bool = compare.eq(released_fds,remaining)
  branch dropped status_out(status_slot,z,state,et,eo,ei,flag) fail()
block status_out(status_ptr:u64,none:u64,record:u64,ttk:u64,opp:u64,peer_ptr:u64,good:u64)
  old:u64 = x86.atomic.cmpxchg64(status_ptr,none,record)''')
    edit(b'  fresh:bool = compare.eq(old,z)\n  branch fresh signal(state,et,eo,ei,flag)',
         b'  fresh:bool = compare.eq(old,none)\n  branch fresh signal(record,ttk,opp,peer_ptr,good)')
    return raw + (ROOT / "src/x86_process_pipe_v1.inc.hepta").read_bytes()


def fixture():
    page = (HERE / "fixtures/x86_process_pipe.S").read_text()
    asm = wait.fixture().replace("user_page:\n", "user_page:\n" + page + "    open_pipe\n")
    asm = asm.replace("fork_ready:\n", "fork_ready:\n    split_pipe\n")
    return asm.replace("    reap 88", "    collect_pipe\n    reap 88")


def pipe_reference():
    """Keep the child writer alive and empty until the parent observes EAGAIN."""
    payload = struct.pack("<Q", PAYLOAD)
    reader, writer = os.pipe2(os.O_NONBLOCK)
    hold, release = os.pipe()

    def refused(function, *args):
        try:
            function(*args)
        except OSError as exc:
            return -exc.errno
        raise ValueError("Linux accepted a refused pipe operation")

    pid = os.fork()
    if not pid:
        os.close(release)
        os.close(reader)
        try:
            if (refused(os.read, reader, 8) == -errno.EBADF and
                    os.read(hold, 1) == b"" and os.write(writer, payload) == 8):
                os._exit(0x25)
        finally:
            os._exit(127)
    os.close(hold)
    os.close(writer)
    try:
        try:
            bad = refused(os.write, writer, payload)
            empty = refused(os.read, reader, 8)
        finally:
            os.close(release)
            waited, status = os.waitpid(pid, 0)
        require((bad, empty, waited, status) == (-errno.EBADF, -errno.EAGAIN, pid, 0x2500),
                "Linux nonblocking or exit mismatch")
        received = os.read(reader, 8)
        eof = os.read(reader, 8)
        require(received == payload and eof == b"", "inherited payload or EOF")
    finally:
        os.close(reader)
    require(refused(os.read, reader, 8) == bad, "closed reader")
    return dict(empty=empty, closed=bad, received=received.hex(), eof=len(eof))


def check_sleep(words, parent_progress):
    wait.check_sleep(words, parent_progress)
    words[76] = words[79] = 0x400002D2


def pipe_calls(words, calls):
    def row(pid, number, result, ticket=None):
        return [0x400000 + pid * 4096, number, result % (1 << 64),
                ticket or (0x2010000 + pid * 256)]

    # Insert the pipe calls around the unchanged fork, yield and wait trace.
    rows = row(1, 293, 0) + calls[:8]
    rows += row(1, 3, 0) + row(1, 1, -9) + row(1, 0, -11)
    rows += calls[8:36]
    rows += row(2, 3, 0) + row(2, 0, -9) + row(2, 1, 8)
    rows += calls[36:-4]
    for nr, result in ((0, 8), (0, 0), (3, 0), (0, -9)):
        rows += row(1, nr, result, 0x23010100)
    rows += calls[-4:]
    require(len(rows) == 4 * SYSCALLS, "pipe trace size")
    words[264:380] = rows
    words[526] = PAYLOAD


def verify(raw, key):
    fork.verify(raw, key, sys.modules[__name__])


if __name__ == "__main__":
    process.main(sys.modules[__name__])
