# SPDX-License-Identifier: GPL-2.0-only
"""Optional pinned native MSR setup and initial-user IRET for real VFS guests."""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

FLAGS = ["HEPTAKERNEL_NATIVE_SYSCALL_SETUP", "HEPTAKERNEL_NATIVE_IRET_USER"]
SUBJECTS = (
    ("native_syscall_setup", "src/x86_syscall_setup.hepta", "native_syscall_setup"),
    ("native_iret_user", "src/x86_iret_user.hepta", "native_iret_user"),
)


def prepare(directory, compile_object, prefix):
    directory = Path(directory).resolve()
    identity = validate_compiler(directory)
    compiler = str(directory / "compiler-rebuilt-2")
    objects, metadata = {}, {}
    for name, source, alias in SUBJECTS:
        obj, meta = compile_object(compiler, name, (ROOT / source).read_bytes(), "f0", alias, prefix)
        meta["source"] = source
        objects[name], metadata[name] = obj, meta
    return objects, metadata, {"compiler": identity, "flags": FLAGS,
                               "source": "src/x86_iret_user.hepta",
                               "initial_user_frame": {"rip": 0x400000, "cs": 0x43,
                                                      "rflags": 0x202, "rsp": 0x602000, "ss": 0x3b}}


def check_boot(path):
    """The initial SYSRET site is absent; remaining sites are syscall returns.

    Keep the independent original non-HIA syscall transport visible. The one
    assembly WRMSR remaining is the 32-bit CPU-mode bootstrap EFER operation.
    """
    asm = subprocess.check_output(["objdump", "-d", path], text=True)
    counts = {op: len(re.findall(r"\b" + op + r"\s*$", asm, re.M)) for op in ("iretq", "sysretq", "wrmsr")}
    # boot.S retains its generic (unreached for these VFS profiles) return in
    # addition to the active VFS return. Neither is initial-user entry.
    if counts != {"iretq": 0, "sysretq": 2, "wrmsr": 1}:
        raise AssertionError(("unexpected assembly privilege fallback", counts))
    initial = asm.split("<rsp0_ring3_exercise64>:", 1)[1].split("<rsp0_ring3_fault64>:", 1)[0]
    if re.search(r"\b(?:sysretq|iretq)\s*$", initial, re.M):
        raise AssertionError("initial user entry still has an assembly transition")
    return counts
