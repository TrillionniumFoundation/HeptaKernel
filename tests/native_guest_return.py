# SPDX-License-Identifier: GPL-2.0-only
"""Explicitly qualified full user-frame return for existing canonical VFS builders."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_user_frame import validate_compiler

FLAGS = ["HEPTAKERNEL_NATIVE_USER_RETURN"]
INPUTS = (
    "arch/x86_64/vfs_guest_native_return.inc.S", "tests/native_guest_return.py",
    "arch/x86_64/vfs_guest_exec_return.inc.S",
    "src/x86_user_return_frame.hepta", "src/x86_user_iret_frame.hepta",
    "tools/bootstrap_hia_user_frame.py", "tools/hia_user_frame_overlay.py",
    "compatibility/hia-user-frame-toolchain-lock.json",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def prepare(core, kernel_directory, directory, compile_object, prefix):
    directory = Path(directory).resolve()
    identity = validate_compiler(directory)
    terminal = directory / "compiler-rebuilt-2"
    qualification = json.loads((directory / "report.json").read_text())["user_frame"]
    objects, records = {}, {}
    subjects = (
        ("native_user_return_frame", "src/x86_user_return_frame.hepta", Path(core)),
        ("native_restore_user_frame", "src/x86_user_iret_frame.hepta", terminal),
    )
    for alias, source_path, compiler in subjects:
        source = (ROOT / source_path).read_bytes()
        obj, metadata = compile_object(str(compiler), alias, source, "f0", alias, prefix)
        metadata.update(source=source_path, compiler_sha256=sha(compiler.read_bytes()))
        if alias == "native_restore_user_frame":
            assert metadata["native_text_sha256"] == qualification["text_sha256"]
            refused = []
            for old in (Path(core), Path(kernel_directory) / "compiler-rebuilt-2"):
                result = subprocess.run([str(old)], input=source, capture_output=True, env={"PATH": ""}, timeout=30)
                assert result.returncode == 2 and not result.stdout
                refused.append({"compiler_sha256": sha(old.read_bytes()), "returncode": result.returncode})
            metadata["original_compilers_refuse_exact_terminal"] = refused
        objects[alias], records[alias] = obj, metadata
    assert validate_compiler(directory) == identity
    return objects, records, {"compiler": identity, "flags": FLAGS,
                               "qualified_terminal": qualification,
                               "saved_user_stack_is_dynamic": True,
                               "native_sysret_claimed": False}


def check_boot(path):
    asm = subprocess.check_output(["objdump", "-d", path], text=True)
    counts = {op: len(re.findall(r"\b" + op + r"\s*$", asm, re.M))
              for op in ("iretq", "sysretq", "wrmsr")}
    assert counts == {"iretq": 0, "sysretq": 0, "wrmsr": 1}, counts
    assert "<gopen_native_return>:" in asm
    return counts
