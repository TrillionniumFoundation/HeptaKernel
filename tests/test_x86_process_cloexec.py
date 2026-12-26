#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check inherited pipe descriptors across failed and committed execve."""
import ctypes
import errno
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
import test_x86_process_wait as wait
import test_x86_process_pipe as pipe
import test_x86_process_exec as execute
from test_x86_process import HERE, ROOT, require


def source():
    raw = pipe.source()
    def edit(before, after):
        nonlocal raw
        require(raw.count(before) == 1, "descriptor composition " + repr(before))
        raw = raw.replace(before, after)
    edit(b'  limit:u64 = const() {"value":30}', b'  limit:u64 = const() {"value":31}')
    edit(b'  begin:u64 = const() {"value":4196416}', b'  begin:u64 = const() {"value":4196384}')
    edit(b'  branch k0p clone(f0p,r0p,i0p,t0p,p0p,n0p,s0p,e0p) normal(f0p,r0p,i0p,t0p,p0p,n0p,v0p,s0p,e0p,w0p)',
         b'''  exec_nr:u64 = const() {"value":59}
  replacing:bool = compare.eq(n0p,exec_nr)
  branch replacing exec(f0p,r0p,i0p,t0p,p0p,n0p,s0p,e0p) other(f0p,r0p,i0p,t0p,p0p,n0p,v0p,s0p,e0p,w0p,k0p)
block exec(ef:u64,er:u64,ei:u64,et:u64,ep:u64,en:u64,es:bool,ee:bool)
  erc:u64 = call(ef,ei) {"function":"f24"}
  jump answer(ef,er,ei,et,ep,en,erc,es,ee)
block other(af0:u64,ar0:u64,ai0:u64,at0:u64,ap0:u64,an0:u64,av0:u64,as0:bool,ae0:bool,aw0:bool,ac0:bool)
  branch ac0 clone(af0,ar0,ai0,at0,ap0,an0,as0,ae0) normal(af0,ar0,ai0,at0,ap0,an0,av0,as0,ae0,aw0)''')
    # Bits 0/1 hold the live reader/writer. Bits 2/3 are per-descriptor flags.
    edit(b'''  valid:bool = compare.eq(flags,mode)
  branch valid check(out,user,addr,z) invalid()
block check(to:u64,base:u64,self:u64,nil:u64)''',
         b'''  marked:u64 = const() {"value":526336}
  ordinary:bool = compare.eq(flags,mode)
  cloexec:bool = compare.eq(flags,marked)
  valid:bool = bool.or(ordinary,cloexec)
  plain:u64 = const() {"value":3}
  tagged:u64 = const() {"value":15}
  state:u64 = select(cloexec,tagged,plain)
  branch valid check(out,user,addr,z,state) invalid()
block check(to:u64,base:u64,self:u64,nil:u64,pair_state:u64)''')
    edit(b'''  branch writable allocate(to,self,nil) fault()
block allocate(dst:u64,slot:u64,empty:u64)
  both:u64 = const() {"value":3}''',
         b'''  branch writable allocate(to,self,nil,pair_state) fault()
block allocate(dst:u64,slot:u64,empty:u64,both:u64)''')
    edit(b'  keep:u64 = select(reader,two,unit)',
         b'''  retain_writer:u64 = const() {"value":10}
  retain_reader:u64 = const() {"value":5}
  keep:u64 = select(reader,retain_writer,retain_reader)''')
    # f22 and f23 already implement the pipe. Relocate the five exec functions.
    body = (ROOT / "src/x86_process_exec_v1.inc.hepta").read_bytes()
    raw += re.sub(rb"\bf(2[2-6])\b", lambda m: b"f" + str(int(m[1]) + 2).encode(), body)
    edit(b'  error:u64 = bit.or(a,b)\n  ret(error)',
         b'''  updated:u64 = bit.or(a,b)
  descriptors:u64 = const() {"value":4195912}
  closed:u64 = call(descriptors) {"function":"f29"}
  error:u64 = bit.or(updated,closed)
  ret(error)''')
    return raw + (ROOT / "src/x86_process_cloexec_v1.inc.hepta").read_bytes()


def fixture(marked=False):
    asm = execute.fixture()
    macros = (HERE / "fixtures/x86_process_pipe.S").read_text().split(".macro split_pipe")[0]
    if marked:
        macros = macros.replace("$2048,%esi", "$526336,%esi")
    setup = macros + """    open_pipe
    movabsq $0x1234abcd85fedcba,%rax
    movq %rax,USER_DATA+112
    pipe_call 1,4,8
    jmp start_fork
pipe_bad:
    ud2
start_fork:
"""
    asm = asm.replace("user_page:\n", "user_page:\n" + setup)
    asm = asm.replace("fork_ready:\n", """fork_ready:
    cmpq $1,%r15
    jne both_open
    pipe_call 3,4,0
both_open:
""")
    # Both failed attempts must leave the original descriptors usable.
    asm = asm.replace("    movabsq $0x00646e6f6365732f,%rax", """    movl $1,%eax
    movl $4,%edi
    xorl %edx,%edx
    syscall
    testq %rax,%rax
    jne user_bad
    xorl %esi,%esi
    movl $USER_DATA+112,%edi
    movabsq $0x00646e6f6365732f,%rax""")
    consume = (HERE / "fixtures/x86_process_cloexec.S").read_text()
    consume = consume.replace("EXPECT_READ", "-9" if marked else "8")
    consume = consume.replace("EXPECT_CLOSE", "-9" if marked else "0")
    asm = asm.replace("    movl $39,%eax\n    syscall\n    testq %rax,%rax\n    jle exec_bad",
                      consume + "    movl $39,%eax\n    syscall\n    testq %rax,%rax\n    jle exec_bad")
    left = 8 if marked else 0
    return asm.replace("    reap 88", f"    pipe_call 0,3,{left}\n    pipe_call 3,3,0\n    reap 88")


class DescriptorProfile:
    BLOCKING, CR3_OPS, LOCKS, TICKS, SIZE, SYSCALLS = True, 10, 130, 62, 20712, 31
    SPIN, IDT, END, RETURN = 0x1F6, 0x117000, 0x302, 0x400002FA
    FIRST_RETURN = {3: 0x400001D2}
    COUNTERS = {1: (2179441, 2198314), 2: (1072437, 1091340), 3: (520503, 536286)}
    CALLBACKS = [0x10D0B0, 0x425000, 0x10D030, 0x400000]
    OBJECT = "993b5ec693602a99aceee9198036690c6b4ef8af2630b75140e862a7953ae8ab"
    source = staticmethod(source)

    def __init__(self, marked):
        self.marked = marked
        self.SCHEMA = "heptakernel.x86-process-" + ("cloexec" if marked else "inherit-exec") + ".v1"
        identity = (
            ("b33505ccf76e8c9de94a6365385340a2376a2874e02f978e39eac3c319947f55",
             "487d785cef1cf0b868baad1cb26cbc95e74d5ab3807bf7446311eb2b57685efa",
             "5b82cb0f792d14c58b4dc8b7c6157ea145ca6810bef195a34e4272f82cab8402"),
            ("eda654440e3ece818316be7b4bdd5ac52c6ba89e3d1ca4bba930a9f757c77eb6",
             "3da42bf9b84053e313420307d347a9db57d4b69fd13f3d5e9b6692d33457b183",
             "655395bcd375541b15632e02bf1e3c4075c761bbf9bb180bc01a647cd8c59b01"),
        )[marked]
        self.IMAGES = {key: (wait.IMAGES[key][0], sha) for key, sha in
                       zip(("wait", "short", "alias"), identity, strict=True)}

    def fixture(self):
        return fixture(self.marked)

    def check_sleep(self, words, progress):
        wait.check_sleep(words, progress)
        words[76] = words[79] = 0x40000299

    def pipe_calls(self, words, calls):
        def row(pid, nr, rc, ticket=0x02010100):
            return [0x400000 + 4096 * pid, nr, rc % (1 << 64), ticket]
        records = row(1, 293, 0) + row(1, 1, 8) + calls[:8] + row(1, 3, 0)
        records += calls[8:-12]
        read, close = (-errno.EBADF, -errno.EBADF) if self.marked else (8, 0)
        for nr, rc in ((59, -errno.EFAULT), (59, -errno.ENOENT), (1, 0), (59, 0),
                       (0, read), (3, close), (39, 2), (110, 1)):
            records += row(2, nr, rc, 0x22010200)
        records += calls[-12:-4] + row(1, 0, 8 if self.marked else 0, 0x23010100)
        records += row(1, 3, 0, 0x23010100) + calls[-4:]
        require(len(records) == 4 * self.SYSCALLS, "exec trace size")
        words[260:384] = records

    def check_exec(self, words, calls):
        words[1536:2560] = [0] * 1024
        words[1536:1539] = [2, 1, 0x4C49564545584543]
        if self.marked:
            words[1539:1541] = [(1 << 64) - errno.EBADF] * 2
            words[526] = pipe.PAYLOAD
        else:
            words[1539] = 8
            words[1550] = pipe.PAYLOAD
        words[2548:2556] = [1, 0x40002FF8, 0, 0, 6, 4096, 9, 0x400000C0]
        words[2562:2564] = [0, 0]

    def verify(self, raw, key):
        fork.verify(raw, key, self)

    def image_reference(self, work):
        subprocess.run(["objcopy", "-O", "binary", "-j", ".user", "smp64", "user.bin"],
                       cwd=work, check=True, timeout=30)
        pages = (work / "user.bin").read_bytes()
        elf = pages[4096:]
        expected = ("747362a9144cbe1170e4166f65973aeb82c2b5b6e5c3588483af13c48b298679",
                    "774672ca3f5f61ecd3ee8fc922167eb3ed1e74a5acb662e6d38fb78bc88c3af6")
        require(len(pages) == 8192 and process.digest(elf) == expected[self.marked], "ELF identity")
        path = work / "second.elf"
        path.write_bytes(elf)
        path.chmod(0o700)
        run = ctypes.CDLL(None, use_errno=True).execve
        encoded = os.fsencode(path)
        payload = struct.pack("<Q", pipe.PAYLOAD)
        reader, writer = os.pipe2(os.O_NONBLOCK | (os.O_CLOEXEC if self.marked else 0))
        try:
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
                    run(encoded, None, None)
                finally:
                    os._exit(127)
            os.close(writer)
            writer = -1
            child, status = os.waitpid(pid, 0)
            require(child == pid and status == 37 << 8, "Linux execve outcome")
            remaining = os.read(reader, 8)
            require(remaining == (payload if self.marked else b"") and os.read(reader, 8) == b"",
                    "Linux descriptor inheritance")
            return dict(elf_sha256=process.digest(elf), cloexec=self.marked,
                        outcome="exit 37", remaining=remaining.hex())
        finally:
            if writer >= 0:
                os.close(writer)
            os.close(reader)


if __name__ == "__main__":
    marked = "--cloexec" in sys.argv
    if marked:
        sys.argv.remove("--cloexec")
    process.main(DescriptorProfile(marked))
