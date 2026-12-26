#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Set or clear FD_CLOEXEC on just the child reader after fork."""
import ctypes
import errno
import fcntl
import os
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
import test_x86_process_wait as wait
import test_x86_process_pipe as pipe
import test_x86_process_cloexec as close
from test_x86_process import HERE, ROOT, require


def source():
    raw = close.source()
    def edit(before, after):
        nonlocal raw
        require(raw.count(before) == 1, "fcntl composition " + repr(before))
        raw = raw.replace(before, after)
    # Keep 39 records at words 260..415, followed by 62 timer records.
    edit(b'  limit:u64 = const() {"value":31}', b'  limit:u64 = const() {"value":39}')
    edit(b'  log_addr:u64 = const() {"value":4197376}', b'  log_addr:u64 = const() {"value":4197632}')
    edit(b'  io:bool = bool.or(manage,data_call)', b'''  ordinary_io:bool = bool.or(manage,data_call)
  fcntl_nr:u64 = const() {"value":72}
  control:bool = compare.eq(nr,fcntl_nr)
  io:bool = bool.or(ordinary_io,control)''')
    edit(b'''  pipe:u64 = const() {"value":293}
  create:bool = compare.eq(number,pipe)
  branch create open(a,b,table,zero) find(table,peer,number,a,b,c,zero,one)''',
         b'''  control_nr:u64 = const() {"value":72}
  fcntl:bool = compare.eq(number,control_nr)
  branch fcntl flags_io(table,a,b,c) ordinary_io(table,peer,number,a,b,c,zero,one)
block flags_io(ft:u64,ff:u64,fc:u64,fa:u64)
  fresult:u64 = call(ft,ff,fc,fa) {"function":"f30"}
  ret(fresult)
block ordinary_io(ot:u64,op_peer:u64,on_nr:u64,oa:u64,ob:u64,oc:u64,oz:u64,ou:u64)
  pipe:u64 = const() {"value":293}
  create:bool = compare.eq(on_nr,pipe)
  branch create open(oa,ob,ot,oz) find(ot,op_peer,on_nr,oa,ob,oc,oz,ou)''')
    return raw + (ROOT / "src/x86_process_fcntl_v1.inc.hepta").read_bytes()


def fixture(marked=False):
    # The child toggles only the reader. Start with the expected read outcome.
    asm = close.fixture(not marked)
    old, new = int(marked), int(not marked)
    original = f"    movl ${526336 if not marked else 2048},%esi"
    require(asm.count(original) == 1, "initial descriptor flags")
    asm = asm.replace(original, f"    movl ${526336 if marked else 2048},%esi")
    value = "0" if marked else "-9"
    end = "    movq %rax,USER_DATA+32\n    cmpq $" + value + ",%rax"
    require(asm.count(end) == 1, "writer check")
    asm = asm.replace(end, end.replace("$" + value, "$-9" if marked else "$0"))
    control = (HERE / "fixtures/x86_process_fcntl.S").read_text()
    asm = asm.replace("user_page:\n", "user_page:\n" + control)
    pivot = "    movabsq $0x00646e6f6365732f,%rax"
    require(asm.count(pivot) == 1, "exec path")
    asm = asm.replace(pivot, f"""    fd_flag 5,1,0,-9
    fd_flag 3,1,0,{old}
    fd_flag 4,1,0,{old}
    fd_flag 3,2,{new + 2},0
    fd_flag 3,1,0,{new}
    fd_flag 4,1,0,{old}
    xorl %esi,%esi
    xorl %edx,%edx
    movl $USER_DATA+112,%edi
""" + pivot)
    return asm.replace("    pipe_call 0,3,", f"    fd_flag 3,1,0,{old}\n    fd_flag 4,1,0,-9\n    pipe_call 0,3,")


class FlagProfile:
    BLOCKING, CR3_OPS, LOCKS, TICKS, SIZE, SYSCALLS = True, 10, 132, 62, 20712, 39
    SPIN, IDT, END, RETURN = 0x1F6, 0x117000, 0x403, 0x400003FB
    FIRST_RETURN = {3: 0x400001D2}
    COUNTERS = {1: (2179389, 2198314), 2: (1072385, 1091340), 3: (520503, 536233)}
    CALLBACKS = [0x10D917, 0x425000, 0x10D897, 0x400000]
    OBJECT = "e18fdf25bc341fc7c4f16cda7e3e292f4f2e1ededb72267547f1121848d0aadf"
    source = staticmethod(source)

    def __init__(self, marked):
        self.marked = marked
        self.SCHEMA = "heptakernel.x86-process-" + ("clearfd" if marked else "setfd") + ".v1"
        identity = (
            ("a8b2a88ee10529d6f69db7c187866e5346d6a1b66ac664850fa1d1d786a29989",
             "8f3742ee7320f8d57a91281567f5e9846100dcecc30199d1e21005d4c9cc373b",
             "6dff291db20f72f22fba9fb1f439f694e8c8a534b159326fc1653cd3c66811f7"),
            ("d4fd6a476699348a748fc167d5c44151bf7ebb6060aeeaa20b2992037071cbcc",
             "98d9674c8c5fa36baadf6a752dd3c83d289d35ce2675c6ee4c5f0dc77660b052",
             "e50168b75241640f3f450f48c35924d30d5330e56768e86064fdbccf27eb31cd"),
        )[marked]
        self.IMAGES = {key: (wait.IMAGES[key][0], sha) for key, sha in
                       zip(("wait", "short", "alias"), identity, strict=True)}

    def fixture(self):
        return fixture(self.marked)

    def check_sleep(self, words, progress):
        wait.check_sleep(words, progress)
        words[76] = words[79] = 0x40000362

    def pipe_calls(self, words, calls):
        # The common verifier writes the original timer journal after this hook.
        # Lay out the expanded syscall journal in check_exec once timers are saved.
        require(len(calls) == 72, "fork trace size")

    def check_exec(self, words, calls):
        words[416:478] = words[384:446]
        close.DescriptorProfile(not self.marked).check_exec(words, calls)
        words[1540] = (1 << 64) - errno.EBADF if self.marked else 0
        def row(pid, nr, rc, ticket=0x02010100):
            return [0x400000 + 4096 * pid, nr, rc % (1 << 64), ticket]
        records = row(1, 293, 0) + row(1, 1, 8) + calls[:8] + row(1, 3, 0)
        records += calls[8:-12]
        read, shut = (8, -errno.EBADF) if self.marked else (-errno.EBADF, 0)
        old, new = int(self.marked), int(not self.marked)
        for nr, rc in ((59, -errno.EFAULT), (59, -errno.ENOENT), (1, 0),
                       (72, -errno.EBADF), (72, old), (72, old), (72, 0), (72, new), (72, old),
                       (59, 0), (0, read), (3, shut), (39, 2), (110, 1)):
            records += row(2, nr, rc, 0x22010200)
        records += calls[-12:-4]
        for nr, rc in ((72, old), (72, -errno.EBADF), (0, 0 if self.marked else 8), (3, 0)):
            records += row(1, nr, rc, 0x23010100)
        records += calls[-4:]
        require(len(records) == 4 * self.SYSCALLS, "fcntl trace size")
        words[260:416] = records

    def verify(self, raw, key):
        fork.verify(raw, key, self)

    def image_reference(self, work):
        subprocess.run(["objcopy", "-O", "binary", "-j", ".user", "smp64", "user.bin"],
                       cwd=work, check=True, timeout=30)
        pages = (work / "user.bin").read_bytes()
        elf = pages[4096:]
        expected = ("03068bfc096ccbdaab5b91f9f23fd721bb6d237832399f38f9955a878c76ef7f",
                    "d1cd36e3486d753bd9e769fa800cfba20fb965019be430fc1fbc0e34c7e67f7d")
        require(len(pages) == 8192 and process.digest(elf) == expected[self.marked], "ELF identity")
        path = work / "second.elf"
        path.write_bytes(elf)
        path.chmod(0o700)
        run = ctypes.CDLL(None, use_errno=True).execve
        encoded = os.fsencode(path)
        payload = struct.pack("<Q", pipe.PAYLOAD)
        reader, writer = os.pipe2(os.O_NONBLOCK | (os.O_CLOEXEC if self.marked else 0))
        try:
            os.set_inheritable(reader, not self.marked)
            os.set_inheritable(writer, not self.marked)
            require(os.write(writer, payload) == 8, "Linux write")
            pid = os.fork()
            if not pid:
                try:
                    # Place the two ends at the same descriptor numbers as in the guest.
                    os.dup2(reader, 3)
                    os.dup2(writer, 4)
                    for fd in (reader, writer):
                        if fd not in (3, 4):
                            os.close(fd)
                    for fd in (3, 4):
                        os.set_inheritable(fd, not self.marked)
                    run(encoded + b".absent", None, None)
                    if ctypes.get_errno() != errno.ENOENT or os.write(4, b"") != 0:
                        os._exit(126)
                    control = fcntl.fcntl
                    old, new = int(self.marked), int(not self.marked)
                    if [control(fd, fcntl.F_GETFD) for fd in (3, 4)] != [old, old]:
                        os._exit(125)
                    if control(3, fcntl.F_SETFD, new + 2) != 0:
                        os._exit(124)
                    if [control(fd, fcntl.F_GETFD) for fd in (3, 4)] != [new, old]:
                        os._exit(123)
                    run(encoded, None, None)
                finally:
                    os._exit(127)
            os.close(writer)
            writer = -1
            child, status = os.waitpid(pid, 0)
            require(child == pid and status == 37 << 8, "Linux execve outcome")
            require(fcntl.fcntl(reader, fcntl.F_GETFD) == int(self.marked), "parent FD_CLOEXEC")
            remaining = os.read(reader, 8)
            require(remaining == (payload if not self.marked else b"") and os.read(reader, 8) == b"",
                    "Linux descriptor inheritance")
            return dict(elf_sha256=process.digest(elf), reader_cloexec=not self.marked, writer_cloexec=self.marked,
                        outcome="exit 37", remaining=remaining.hex())
        finally:
            if writer >= 0:
                os.close(writer)
            os.close(reader)


if __name__ == "__main__":
    marked = "--clearfd" in sys.argv
    if marked:
        sys.argv.remove("--clearfd")
    process.main(FlagProfile(marked))
