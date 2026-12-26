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
import test_x86_process_wait as wait
from test_x86_process import HERE, ROOT, require

import test_x86_process_exec as execute


def source():
    raw = execute.source()
    # Keep the four callback slots and the IRQ log disjoint from 28 records.
    for field, limit in ((b'limit:u64 = const() {"value":24}', b'limit:u64 = const() {"value":28}'),
                         (b'begin:u64 = const() {"value":4196608}', b'begin:u64 = const() {"value":4196480}')):
        require(raw.count(field) == 1, "syscall journal")
        raw = raw.replace(field, limit)
    before, old = raw.split(b"fn f22(")
    shared = b"fn f23(" + old.split(b"fn f23(")[1]
    shared = shared.replace(b"f26(frame:u64)", b"f26(frame:u64,sp:u64)")
    shared = shared.replace(b"block start(frame:u64)\n  zero:", b"block start(frame:u64,sp:u64)\n  zero:")
    initial = b'arg3:u64 = const() {"value":1073754016}'
    require(shared.count(initial) == 1, "initial stack")
    shared = shared.replace(initial, b'arg3:u64 = bit.or(sp,zero)')
    fragment = (ROOT / "src/x86_process_arguments_v1.inc.hepta").read_bytes()
    start, helpers = fragment.split(b"fn f27(")
    return before + start + shared + b"fn f27(" + helpers


def fixture():
    assembly = execute.fixture()
    for original, actual in (("exec", "arguments"), ("elf", "argv_elf")):
        old = (HERE / f"fixtures/x86_process_{original}.S").read_text()
        new = (HERE / f"fixtures/x86_process_{actual}.S").read_text()
        require(assembly.count(old) == 1, "exec fixture")
        assembly = assembly.replace(old, new)
    return assembly


class ArgumentProfile(execute.ExecProfile):
    SCHEMA = "heptakernel.x86-process-arguments.v1"
    LOCKS, SYSCALLS = 124, 27
    IDT, END, RETURN = 0x116000, 0x324, 0x4000031C
    CALLBACKS = [0x10C7FA, 0x425000, 0x10C77A, 0x400000]
    OBJECT = "99251927e0516b09fb0f8fd0cf0594d3fd1db7b8608646f419fdc576ff776651"
    IMAGES = {k: (wait.IMAGES[k][0], sha) for k, sha in zip(("wait", "short", "alias"), (
        "7820dab4e5d67c6c60b321d2cdcbedf781efe62e702b3f9b7196a61edd9f87da",
        "a2250bc118e75edab262e1a6f76991800877858166e7714ee4c5a18052eb7cfa",
        "4784d00c2d37f90164482eaa8ea4103389086355302cff8afa227dc9ac883f13",
    ), strict=True)}
    source = staticmethod(source)
    fixture = staticmethod(fixture)

    def __init__(self):
        self.malformed = False

    def check_sleep(self, words, progress):
        wait.check_sleep(words, progress)
        words[76] = words[79] = 0x400002FB

    def check_exec(self, words, calls):
        records = calls[:-12]
        for nr, rc in [(59, -errno.EFAULT), (59, -errno.ENOENT), (59, -errno.EFAULT),
                       (59, -errno.E2BIG), (59, -errno.E2BIG), (59, -errno.EFAULT),
                       (59, 0), (39, 2), (110, 1)]:
            records += [0x402000, nr, rc % (1 << 64), 0x22010200]
        records += calls[-12:]
        require(len(records) == 4 * self.SYSCALLS, "exec trace size")
        words[272:272+len(records)] = records
        words[1536:2560] = [0] * 1024
        words[1536:1539] = [2, 1, 0x4C49564545584543]
        words[2540:2552] = [2, 0x40002FE8, 0x40002FF0, 0, 0x40002FF8, 0,
                            6, 4096, 9, 0x400000C0, 0, 0]
        words[2557:2560] = [int.from_bytes(s, "little") for s in (b"/second", b"beta", b"K=A=")]
        words[2562:2564] = words[2558:2560]

    def image_reference(self, work):
        # The last link differs only in supervisor refusal inputs.
        subprocess.run(["objcopy", "-O", "binary", "-j", ".user", "smp64", "user.bin"],
                       cwd=work, check=True, timeout=30)
        pages = (work / "user.bin").read_bytes()
        elf = pages[4096:]
        expected = "8fa5892385972aaa824af54f2325332521d601e0b4bfb243d1bc5e89e74572c5"
        require(len(pages) == 8192 and process.digest(elf) == expected, "ELF identity")
        path = work / "second.elf"
        path.write_bytes(elf)
        path.chmod(0o700)
        run = ctypes.CDLL(None, use_errno=True).execve
        encoded = os.fsencode(path)
        argv = (ctypes.c_char_p * 3)(b"/second", b"beta", None)
        envp = (ctypes.c_char_p * 2)(b"K=A=", None)
        pid = os.fork()
        if not pid:
            run(encoded, argv, envp)
            os._exit(127)
        child, status = os.waitpid(pid, 0)
        require(child == pid and status == 37 << 8, "Linux argument stack")
        return dict(elf_sha256=process.digest(elf), outcome="exit 37", argc=2, envc=1)


if __name__ == "__main__":
    process.main(ArgumentProfile())
