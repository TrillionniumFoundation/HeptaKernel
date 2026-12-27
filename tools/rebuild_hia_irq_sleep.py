# SPDX-License-Identifier: GPL-2.0-only
"""Compile the IRQ0 return gate for a low-half system call interrupted at CS 8."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hia_irqclock_overlay as timer
import bootstrap_hia_irq_wait as wait

PROFILE = "hepta.hia.program.irq-sleep.v1"
ENTRY = ROOT / "src/x86_irqclock_entry_v1.hepta"


def digest(data):
    return sha256(data).hexdigest()


def source():
    return ENTRY.read_bytes().replace(timer.PROFILE.encode(), PROFILE.encode())


def author(root):
    sys.path.insert(0, str(root))
    from tools import qualify_hia_kernel_selfhost_invlpg as base
    # An interrupt gate enters CS 0x18. The interrupted low-half handler
    # entered through SYSCALL with STAR selecting CS 0x08 and SS 0x10.
    # Specialize only the saved CS comparison, before and after dispatch.
    def interrupted(text):
        old = bytes.fromhex("4883b88000000018")
        if text.count(old) != 1:
            raise ValueError("saved CS check changed")
        return text.replace(old, old[:-1] + bytes([8]))
    old = base.kernel_irq
    gate = SimpleNamespace(SAVE=old.SAVE, PRECHECK=interrupted(old.PRECHECK),
                           DISPATCH=old.DISPATCH,
                           frame=SimpleNamespace(ENCODING=interrupted(old.frame.ENCODING)))
    original = timer.extend

    def extend(data, once, _):
        result = original(data, once, gate)
        return result.replace("hepta.hia.program.irqclock.v1", PROFILE)
    with patch.object(timer, "extend", extend), patch.object(timer, "PROFILE", PROFILE):
        raw, shape = timer.candidate(base, bridge=False)
    return raw.replace(b" selfhost\n", b" selfhost_exec\n", 1), shape


def run(tool, data, folder):
    result = subprocess.run([tool], input=data, cwd=folder, capture_output=True,
                            env={"PATH": ""}, check=True, timeout=180)
    if result.stderr:
        raise ValueError("unexpected native diagnostic")
    return result.stdout


SEED = "3d40544711a2d1026f10b08194e7e0f507e10a5a14e8925e229a26f828ce7351"
COMPILER = "b95b7bffa660402fdca84483539ccbfe2c0932418d0bf1142b3d8716f0610666"
SOURCE = "808c853c8a6aef0e13f21c1c5cbacc2c3b889cb7771537e344d22ecc63b76a0b"
OBJECT = "75c50a63410b21045eae2426d64969573c1a41a97526bb52d438327aacfe993e"


def validate(out):
    for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        if digest((out / name).read_bytes()) != COMPILER:
            raise ValueError("interrupt gate compiler changed")
    if digest((out / "entry.o").read_bytes()) != OBJECT or digest(source()) != SOURCE:
        raise ValueError("interrupt gate changed")


def rebuild(root, compiler, out):
    identity = wait.validate_compiler(compiler)
    pin = identity["commit"]
    before = wait.source_identity(root, pin)
    out.mkdir()
    data, shape = author(root)
    if digest(data) != SEED or digest(source()) != SOURCE:
        raise ValueError("interrupt authoring changed")
    tool = compiler / "compiler-rebuilt-2"
    for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        native = run(tool, data, out)
        if digest(native) != COMPILER:
            raise ValueError("interrupt compiler identity " + name)
        tool = out / name
        tool.write_bytes(native)
        tool.chmod(0o700)
    obj = run(tool, source(), out)
    if digest(obj) != OBJECT or run(out / "compiler", source(), out) != obj:
        raise ValueError("timer entry differs")
    (out / "entry.o").write_bytes(obj)
    validate(out)
    invalid = (ENTRY.read_bytes(), source().replace(b"privilege,", b""),
               source().replace(b"write,", b""), source().replace(b"trap user", b"ret()"),
               source().replace(b"timer_frame()", b"timer_frame(unknown)"))
    for fragment in invalid:
        result = subprocess.run([tool], input=fragment, cwd=out, capture_output=True,
                                env={"PATH": ""}, timeout=60)
        if result.returncode != 2:
            raise ValueError("unexpected timer entry acceptance")
    if wait.source_identity(root, pin) != before or wait.validate_compiler(compiler) != identity:
        raise ValueError("timer gate inputs changed")
    print(json.dumps(dict(status="PASS", hepta=pin, shape=shape, compiler_sha256=COMPILER,
                          object_sha256=OBJECT, refusals=len(invalid), generations=3), sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "wait", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    rebuild(args.root.resolve(), args.wait.resolve(), args.output.resolve())
