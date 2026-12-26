#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replace the active child image on execve while a parent blocks in wait4."""
import ctypes
import errno
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_process as process
import test_x86_process_fork as fork
import test_x86_process_wait as wait
from test_x86_process import HERE, ROOT, require

def source():
    raw = wait.source()
    pivot = b'  branch create clone(f,r,id,t,ptr,nr,switch_task,exit) normal(f,r,id,t,ptr,nr,value,switch_task,exit,wait)'
    require(raw.count(pivot) == 1, "exec dispatch")
    raw = raw.replace(pivot, b'''  exec_nr:u64 = const() {"value":59}
  replacing:bool = compare.eq(nr,exec_nr)
  branch replacing exec(f,r,id,t,ptr,nr,switch_task,exit) other(f,r,id,t,ptr,nr,value,switch_task,exit,wait,create)
block exec(ef:u64,er:u64,ei:u64,et:u64,ep:u64,en:u64,es:bool,ee:bool)
  erc:u64 = call(ef,ei) {"function":"f22"}
  jump answer(ef,er,ei,et,ep,en,erc,es,ee)
block other(af0:u64,ar0:u64,ai0:u64,at0:u64,ap0:u64,an0:u64,av0:u64,as0:bool,ae0:bool,aw0:bool,ac0:bool)
  branch ac0 clone(af0,ar0,ai0,at0,ap0,an0,as0,ae0) normal(af0,ar0,ai0,at0,ap0,an0,av0,as0,ae0,aw0)''')
    return raw + (ROOT / "src/x86_process_exec_v1.inc.hepta").read_bytes()


def fixture(malformed=False):
    asm = wait.fixture()
    program = (HERE / "fixtures/x86_process_elf.S").read_text()
    request = (HERE / "fixtures/x86_process_exec.S").read_text()
    if malformed:
        require(program.count("0x10102464c457f") == 1, "ELF magic")
        program = program.replace("0x10102464c457f", "0x10102464c457e")
        request = request.replace("    ud2", """    cmpq $-8,%rax
    jne user_bad
    movabsq $0x00646e6f6365732f,%rax
    cmpq %rax,USER_DATA+112
    jne user_bad
    movq $0,USER_DATA+112
    movl $0x125,%edi
    movl $231,%eax
    syscall
    ud2""")
    asm = asm.replace("    movl $0x125,%edi\n    movl $231,%eax\n    syscall\n", request)
    marker = "    .fill 4096-(.-user_page),1,0xcc\n"
    require(asm.count(marker) == 1 and asm.count("user_pt_b: .skip 4096") == 1, "image layout")
    asm = asm.replace(marker, marker + program)
    return asm.replace("user_pt_b: .skip 4096\n", "") + "user_pt_b: .skip 4096\n"


class ExecProfile:
    """Check the same HIA object against either a loadable or a malformed child."""
    BLOCKING, CR3_OPS, LOCKS, TICKS, SIZE = True, 10, 107, 62, 20712
    SPIN, IDT = 0x174, 0x115000
    FIRST_RETURN = {3: 0x40000150}
    COUNTERS = {1: (2180126, 2198314), 2: (1073123, 1091340), 3: (520503, 536971)}
    CALLBACKS = [0x10ADDA, 0x425000, 0x10AD5A, 0x400000]
    OBJECT = "6ab79a5bc3d67ff3954b8bd9c26ca18adfde4408dfbad604abd3a048b3af31c9"
    source = staticmethod(source)

    def __init__(self, malformed):
        self.malformed = malformed
        self.SCHEMA = "heptakernel.x86-process-" + ("bad-elf" if malformed else "exec") + ".v1"
        self.SYSCALLS = 21 if malformed else 23
        self.END = 0x258 if malformed else 0x226
        self.RETURN = 0x40000000 + self.END - 8
        identity = (
            ("36a978467243ab50f9b5827598223f3117f4827ec69b50451ebf3c66d98dbf46",
             "05a3a7b4b4f6cd0e2dd569a7e3cd13ddd2f4977066d4612f98141f7dc45fe97d",
             "0afe7685c327074ccf50959f957c691b523a271f81ba0e485451252af430801d"),
            ("f179818a7f749f92169b50fcb97735ff69d17609d008af327647e1ee3e26cc9a",
             "c9e7289750bd49f72141961daeb9335cb0ef65aa436b998a3ef139016154f257",
             "017b6295f866766c750a26e60939bef2891d8b8ddd6c74b80a5ebfdfb0e40715"),
        )[malformed]
        self.IMAGES = {key: (wait.IMAGES[key][0], sha) for key, sha in
                       zip(("wait", "short", "alias"), identity, strict=True)}

    def fixture(self):
        return fixture(self.malformed)

    def check_sleep(self, words, progress):
        wait.check_sleep(words, progress)
        words[76] = words[79] = 0x4000022F if self.malformed else 0x400001FD

    def check_exec(self, words, calls):
        operations = [(59, -errno.EFAULT), (59, -errno.ENOENT)]
        if self.malformed:
            operations.append((59, -errno.ENOEXEC))
        else:
            operations.extend(((59, 0), (39, 2), (110, 1)))
            words[1536:2560] = [0] * 1024
            words[1536:1539] = [2, 1, 0x4C49564545584543]
            words[2548:2556] = [1, 0x40002FF8, 0, 0, 6, 4096, 9, 0x400000C0]
            words[2562:2564] = [0, 0]
        records = calls[:-12]
        for nr, rc in operations:
            records += [0x402000, nr, rc % (1 << 64), 0x22010200]
        records += calls[-12:]
        require(len(records) == 4 * self.SYSCALLS, "exec trace size")
        words[288:288+len(records)] = records

    def verify(self, raw, key):
        fork.verify(raw, key, self)

    def image_reference(self, work):
        # The last link differs only in supervisor refusal inputs.
        subprocess.run(["objcopy", "-O", "binary", "-j", ".user", "smp64", "user.bin"],
                       cwd=work, check=True, timeout=30)
        pages = (work / "user.bin").read_bytes()
        elf = pages[4096:]
        expected = ("2a8dde9ab3a011dc353f1adb8f5e47d1bf1b66c209a1785ffc36b2bee1e6c50d",
                    "09c863c3ffa37f291f8324a9429be7c712073e09d3394af24428438918367b62")
        require(len(pages) == 8192 and process.digest(elf) == expected[self.malformed], "ELF identity")
        path = work / "second.elf"
        path.write_bytes(elf)
        path.chmod(0o700)
        run = ctypes.CDLL(None, use_errno=True).execve
        encoded = os.fsencode(path)
        pid = os.fork()
        if not pid:
            run(encoded, None, None)
            os._exit(100 if ctypes.get_errno() == errno.ENOEXEC else 127)
        child, status = os.waitpid(pid, 0)
        require(child == pid and status == (100 if self.malformed else 37) << 8,
                "Linux execve outcome")
        return dict(elf_sha256=process.digest(elf), outcome="ENOEXEC" if self.malformed else "exit 37")


if __name__ == "__main__":
    malformed = "--malformed" in sys.argv
    if malformed:
        sys.argv.remove("--malformed")
    process.main(ExecProfile(malformed))
