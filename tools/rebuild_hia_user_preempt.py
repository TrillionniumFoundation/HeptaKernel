#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the existing selected IRQ frame and full user-entry terminals."""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rebuild_hia_irqclock as bridge
from rebuild_hia_irqclock import checked, require, compile_unit, ROOT

INPUTS = {
    "hia_irq_switch_overlay.py": "2db8be39ffc445e082d2b955d89172eeff02be8306ae48b6d0b5d97d305d025d",
    "hia_irq_user_overlay.py": "2ffba268ee0429e48d438128645913f3567e0c06abfe57335af97587ac11a92a",
    "hia_user_frame_overlay.py": "5793bcebd3774fac765779fade39c7512c9097916aa29ad21d3b534d5750573b",
}
LOCKS = {
    "irq-switch": ("d6fc6a2bf6b8acb6120202a8e3a8553162275586ce061617a73fc31c32f33bc2",
                   "56b1b68745063c18a0c4821fb85ee148bfdd2d14bce9374c4812842db6b68edb"),
    "user-frame": ("c8e3e5436f7a5aded2b531198cfa15118c15064402a97f0fa025fa48860c7440",
                   "11aed7a569b7c554423b578c904e501f39e0f24382141154fe951a07b413a9f6"),
}


def rebuild(root, compiler, output, verify, syscall=False):
    seed = json.loads(checked(bridge.LOCK, bridge.LOCK_SHA))
    checked(compiler, seed["bridge"]["compiler_sha256"])
    inputs = {}
    profiles = LOCKS.copy()
    if syscall:
        profiles["syscall-capture"] = (
            "bf83fb9cf3c4a88495beed6d4e2d9216e3814eef49272d400baba9707193809a",
            "5f4f0a6d6288bcc2d52f10235d6c90bf8948a5ae9f137efa91ceb5b3f100d5b9")
    for key, (identity, _) in profiles.items():
        path = ROOT / "compatibility" / f"hia-{key}-toolchain-lock.json"
        inputs[key] = json.loads(checked(path, identity))
        require(inputs[key]["commit"] == seed["commit"], "inconsistent Hepta revisions")
    if not verify:
        output.mkdir(parents=True, exist_ok=False)
    expected = set()

    def artifact(name, raw, executable=False):
        target = output / name
        expected.add(name)
        if not verify:
            with target.open("xb") as stream:
                stream.write(raw)
            if executable:
                target.chmod(0o755)
        require(not target.is_symlink() and target.is_file() and target.read_bytes() == raw, name)
        return target

    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        bridge.author(root, work, seed)
        for name, digest in INPUTS.items():
            (work / name).write_bytes(checked(ROOT / "tools" / name, digest))
        from tools import qualify_hia_kernel_selfhost_invlpg as upstream
        import hia_irq_switch_overlay as irq
        import hia_user_frame_overlay as entry
        overlays = [("irq-switch", irq), ("user-frame", entry)]
        if syscall:
            name = "hia_syscall_capture_overlay.py"
            (work / name).write_bytes(checked(ROOT / "tools" / name,
                "3780de59cb27b99124c6fcf11e2c033706db9e805e9dfb6a48d5dca34505af8b"))
            import hia_syscall_capture_overlay as dispatch
            overlays.append(("syscall-capture", dispatch))
        for key, overlay in overlays:
            lock = inputs[key]
            raw, _ = overlay.candidate_source(upstream)
            require(sha256(raw).hexdigest() == lock["compiler_source_sha256"], "compiler source")
            src = raw.replace(b" selfhost\n", b" selfhost_exec\n", 1)
            artifact(key + ".hepta", src)
            tool = compiler
            unit = overlay.program()
            if key == "irq-switch":
                require(unit == (ROOT / "src/x86_native_irq_switch.hepta").read_bytes(), "gate input")
            if key == "syscall-capture":
                require(unit == (ROOT / "src/x86_native_syscall_dispatch.hepta").read_bytes(), "syscall input")
            for gen in range(3):
                binary = compile_unit(tool, src, work, lock["compiler_sha256"])
                tool = artifact(f"{key}-{gen}", binary, True)
                obj = compile_unit(tool, unit, work, profiles[key][1])
            artifact(key + ".o", obj)
    require({f.name for f in output.iterdir()} == expected, "compiler output inventory")
    checked(compiler, seed["bridge"]["compiler_sha256"])
    print(json.dumps(dict(generations=3 * len(profiles), verified=True, objects={k: v[1] for k, v in profiles.items()},
                          full_linux_acceptance="HOLD")))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("--root", "--bridge", "--output"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--verify", action="store_true")
    p.add_argument("--syscall", action="store_true", help="also reproduce the shared-frame SYSCALL entry")
    args = p.parse_args()
    rebuild(args.root.resolve(strict=True), args.bridge.resolve(strict=True), args.output.resolve(), args.verify, args.syscall)
