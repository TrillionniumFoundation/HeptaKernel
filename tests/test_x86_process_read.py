#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resume a live pending read on data or final writer exit."""
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
import test_x86_process_wait as wait
import test_x86_process_pipe as pipe
from test_x86_process import HERE, ROOT, require

def source():
    raw = pipe.source()
    def edit(before, after):
        nonlocal raw
        require(raw.count(before) == 1, "blocking pipe composition " + repr(before))
        raw = raw.replace(before, after)
    edit(b'  mode:u64 = const() {"value":2048}', b'  mode:u64 = const() {"value":0}')
    edit(b'  jump answer(rf0,rr0,ri0,rt0,rp0,rn0,pipe_result,rs0,re0)', b'''  blocked:u64 = const() {"value":18446744073709551605}
  reading:u64 = const() {"value":0}
  waiting_for_data:bool = compare.eq(pipe_result,blocked)
  is_read:bool = compare.eq(rn0,reading)
  park:bool = bool.and(waiting_for_data,is_read)
  branch park suspend(rf0,ri0,rt0) answer(rf0,rr0,ri0,rt0,rp0,rn0,pipe_result,rs0,re0)''')
    edit(b'  branch changed done() fault()', b'''  branch changed notify(next,prior) fault()
block notify(written:u64,was:u64)
  published:bool = compare.gt(written,was)
  branch published signal(written) done()
block signal(token:u64)
  woken:u64 = call(token) {"function":"f24"}
  signaled:bool = compare.eq(woken,token)
  branch signaled done() fault()''')
    edit(b'  woken:u64 = call(status) {"function":"f20"}', b'''  child_exit:u64 = const() {"value":2}
  woken:u64 = call(child_exit) {"function":"f24"}''')
    edit(b'  branch original complete(frame,ptr,nr,one,root,ticket,zero) fail()', b'''  branch original complete(frame,ptr,nr,one,root,ticket,zero) read_check(frame,ptr,nr,one,root,ticket,zero)
block read_check(rf:u64,rp:u64,rn:u64,ri:u64,rr:u64,rt:u64,rz:u64)
  reading:bool = compare.eq(rn,rz)
  branch reading retry(rf,rp,rn,ri,rr,rt,rz) fail()
block retry(bf:u64,bp:u64,bn:u64,bi:u64,br:u64,bt:u64,bz:u64)
  result:u64 = call(bf,bi,bn) {"function":"f22"}
  full:u64 = const() {"value":8}
  eof:bool = compare.eq(result,bz)
  received:bool = compare.eq(result,full)
  completed:bool = bool.or(eof,received)
  branch completed publish(bf,bp,bn,br,bt,bz,result) fail()''')
    edit(b'  prior:u64 = x86.atomic.cmpxchg64(p,n,answer)\n  trace:u64 = call(r,n,answer,t) {"function":"f17"}\n  accepted:bool = compare.eq(prior,n)\n  logged:bool = compare.eq(trace,z)\n  ok:bool = bool.and(accepted,logged)\n  branch ok done(f) fail()', b'''  jump publish(f,p,n,r,t,z,answer)
block publish(out_frame:u64,reg:u64,number:u64,cr:u64,stamp:u64,nil:u64,rc:u64)
  prior:u64 = x86.atomic.cmpxchg64(reg,number,rc)
  trace:u64 = call(cr,number,rc,stamp) {"function":"f17"}
  accepted:bool = compare.eq(prior,number)
  logged:bool = compare.eq(trace,nil)
  ok:bool = bool.and(accepted,logged)
  branch ok done(out_frame) fail()''')
    return raw + (ROOT / "src/x86_process_read_v1.inc.hepta").read_bytes()


def fixture(eof=False):
    page = (HERE / "fixtures/x86_process_pipe.S").read_text()
    prefix, program = page.split(".macro split_pipe\n")
    head = prefix.replace("movl $2048,%esi", "movl $0,%esi")
    asm = wait.fixture().replace("user_page:\n", "user_page:\n" + head + "    open_pipe\n")
    asm = asm.replace("fork_ready:\n", """fork_ready:
    cmpq $1,%r15
    jne close_read_end
    pipe_call 3,4,0
    pipe_call 1,4,-9
    jmp pipe_ready
close_read_end:
    pipe_call 3,3,0
    pipe_call 0,3,-9
    jmp pipe_ready
pipe_bad:
    ud2
pipe_ready:
""")
    writing = program[program.index("    movabsq $0x1234"):program.index("    jmp pipe_ready\npipe_bad")]
    if not eof:
        asm = asm.replace("    movl $0x125,%edi", writing + "    movl $0x125,%edi")
    receive = """    pipe_call 0,3,0
    cmpq $0,USER_DATA+112
    jne pipe_bad
""" if eof else """    pipe_call 0,3,8
    movabsq $0x1234abcd85fedcba,%rax
    cmpq %rax,USER_DATA+112
    jne pipe_bad
"""
    asm = asm.replace("user_reap:\n", "user_reap:\n" + receive)
    return asm.replace("    reap 88", """    pipe_call 0,3,0
    pipe_call 3,3,0
    pipe_call 0,3,-9
    reap 88""")


class PipeRead:
    """Test one pending parent read through the live fork and child-exit path."""
    BLOCKING, CR3_OPS, LOCKS, TICKS, SIZE = True, 8, 87, 62, 20712
    IDT = 0x115000
    CALLBACKS = [0x10B4CC, 0x425000, 0x10B44C, 0x400000]
    COUNTERS = {1: (2179315, 2198314), 2: (1072311, 1091340), 3: (520503, 536159)}
    OBJECT = "b2efdded664008b5474526e8df991f5c4ea848522b6e53dce202e96ed2630bcb"
    source = staticmethod(source)

    def __init__(self, eof):
        self.eof = eof
        self.SCHEMA = "heptakernel.x86-process-" + ("eof" if eof else "read") + ".v1"
        self.SYSCALLS = 27 if eof else 28
        self.SPIN, self.END = (0x222, 0x32C) if eof else (0x226, 0x377)
        self.RETURN = 0x40000000 + self.END - 8
        self.FIRST_RETURN = {3: 0x40000202}
        identity = (
            ("08fb1021f96b726707bede00912ebe42756a20159de0ae34f820e36f64a699c9",
             "c4a890e884e85ad8153948f5fc58808af944b1a888b7d85a1617118c0f2dcff5",
             "487f7deb561db90c6cfab403ebac40a9bcfd693846384c6fadbc2b91a38601de"),
            ("d63fe0878af34df715cd5d263706be64ab57ebb07f81807a253154f1ac277aa0",
             "2d92d578a8ae4ca38e1408dff2a73c54c436bcf2d772e13bdf7f33d2fe0c75c9",
             "e83339503395c518e315db7a69893901b7cc560d24272f310cae5e74252f19b7"),
        )[eof]
        self.IMAGES = {key: (pipe.IMAGES[key][0], sha) for key, sha in
                       zip(("wait", "short", "alias"), identity, strict=True)}

    def fixture(self):
        return fixture(self.eof)

    def check_sleep(self, words, parent_progress):
        ip = 0x40000274 if self.eof else 0x400002B6
        words[64:84] = [1, parent_progress, 0, 0, 0x246, 0, 0, 0, 0, 3, 0x40001070,
                        8, ip, 0, 0 if self.eof else 8, ip, 67, 0x246, 0x40003000, 59]
        words[197:199] = [0x22000101, 0x22000100]
        words[205] = 2 if self.eof else 1

    def pipe_calls(self, words, calls):
        def row(pid, nr, result, ticket=None):
            return [0x400000 + pid * 4096, nr, result % (1 << 64),
                    ticket or (0x2010000 + pid * 256)]
        rows = row(1, 293, 0) + calls[:8]
        rows += row(1, 3, 0) + row(1, 1, -9) + calls[8:36]
        rows += row(2, 3, 0) + row(2, 0, -9) + calls[36:-12]
        if not self.eof:
            rows += row(2, 1, 8, 0x22010200)
            words[526] = pipe.PAYLOAD
        rows += calls[-12:-8] + row(1, 0, 0 if self.eof else 8, 0x23010100)
        rows += calls[-8:-4]
        for nr, result in ((0, 0), (3, 0), (0, -9)):
            rows += row(1, nr, result, 0x23010100)
        rows += calls[-4:]
        require(len(rows) == self.SYSCALLS * 4, "blocking read syscall trace")
        words[264:264+len(rows)] = rows

    def verify(self, raw, key):
        fork.verify(raw, key, self)

    def pipe_reference(self):
        payload = b"" if self.eof else struct.pack("<Q", pipe.PAYLOAD)
        reader, writer = os.pipe2(0)
        pid = os.fork()
        if not pid:
            os.close(reader)
            try:
                if self.eof or os.write(writer, payload) == 8:
                    os._exit(0x25)
            finally:
                os._exit(127)
        os.close(writer)
        try:
            try:
                require(os.get_blocking(reader), "Linux nonblocking read end")
                data = os.read(reader, 8)
            finally:
                waited, status = os.waitpid(pid, 0)
            require((waited, status, data) == (pid, 0x2500, payload), "Linux pipe or wait")
            require(os.read(reader, 8) == b"", "last writer not released")
        finally:
            os.close(reader)
        return dict(first=len(data), payload=data.hex(), eof=0, status=status)


if __name__ == "__main__":
    eof = "--eof" in sys.argv
    if eof:
        sys.argv.remove("--eof")
    process.main(PipeRead(eof))
