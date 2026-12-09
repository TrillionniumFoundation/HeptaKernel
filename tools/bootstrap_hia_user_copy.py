#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bootstrap a separate native compiler for the bounded CPL0 copy profile."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BASE_LOCK = ROOT / "compatibility/hia-kernel-toolchain-lock.json"
LOCK = ROOT / "compatibility/hia-user-copy-toolchain-lock.json"
OVERLAY = ROOT / "tools/hia_user_copy_overlay.py"
SUBJECT = ROOT / "src/x86_user_copy.hepta"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_overlay():
    spec = importlib.util.spec_from_file_location("heptakernel_user_copy_overlay", OVERLAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_identity(root, commit):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
    if Path(git("rev-parse", "--show-toplevel")).resolve() != root:
        raise RuntimeError("--root must be the pinned Hepta checkout")
    if git("rev-parse", "HEAD") != commit or git("status", "--porcelain", "--untracked-files=all"):
        raise RuntimeError("Pinned Hepta source must have the exact clean identity")
    return dict(commit=commit, tree=git("rev-parse", "HEAD^{tree}"), worktree_clean=True)


def compile_object(exe, subject, output, name, expected=0):
    path = output / (name + ".o")
    (output / (name + ".hepta")).write_bytes(subject)
    result = subprocess.run([str(exe)], input=subject, capture_output=True,
                            cwd=output, env={"PATH": ""}, timeout=90)
    (output / (name + ".stderr")).write_bytes(result.stderr)
    if result.returncode != expected or result.stderr:
        raise AssertionError((name, result.returncode, result.stderr[:200]))
    if expected:
        if result.stdout:
            raise AssertionError((name, "refusal emitted bytes"))
    else:
        if not result.stdout.startswith(b"\x7fELF"):
            raise AssertionError((name, "not native ELF"))
        path.write_bytes(result.stdout)
    return result.stdout


def read_symbols(path):
    result = {}
    for line in subprocess.check_output(["nm", "-S", "--defined-only", str(path)], text=True).splitlines():
        parts = line.split()
        if len(parts) == 4:
            result[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return result


def inspect_subject(path, output):
    symbols = read_symbols(path)
    if set(symbols) != {"native_user_copy", "native_pf_copy"}:
        raise AssertionError(("unexpected exports", symbols))
    if subprocess.check_output(["nm", "-u", str(path)]).strip():
        raise AssertionError("numeric copy must not import a target implementation")
    text_file = output / "user-copy.native-text.bin"
    subprocess.run(["objcopy", "--dump-section", ".text=" + str(text_file), str(path)], check=True)
    text = text_file.read_bytes()
    assembly = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", str(path)], text=True)
    (output / "user-copy.disassembly").write_text(assembly)
    rows = []
    for line in assembly.splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*?))?\s*", line)
        if match:
            rows.append((int(match[1], 16), match[2], match[3] or ""))
    start, size = symbols["native_user_copy"]
    copy_rows = [row for row in rows if start <= row[0] < start + size]
    pstart, psize = symbols["native_pf_copy"]
    pf_rows = [row for row in rows if pstart <= row[0] < pstart + psize]
    if any(row[1] == "swapgs" for row in pf_rows):
        raise AssertionError("CPL0 recovery must not exchange GS")
    if [row[1] for row in pf_rows[-2:]] != ["iretq", "ud2"]:
        raise AssertionError("missing full native IRETQ/sentinel")
    reads = [row for row in copy_rows if row[1:] == ("movzbl", "(%r8),%eax")]
    writes = [row for row in copy_rows if row[1:] == ("mov", "%al,(%r8)")]
    if len(reads) != 1 or len(writes) != 1:
        raise AssertionError(("non-unique user instructions", reads, writes))
    leas = []
    for address, mnemonic, operands in copy_rows:
        if mnemonic == "lea" and "(%rip),%rax" in operands:
            match = re.search(r"#\s*([0-9a-f]+)", operands)
            if not match:
                raise AssertionError(("unresolved relative label", operands))
            leas.append(int(match[1], 16))
    if len(leas) != 4 or leas[0] != reads[0][0] or leas[2] != writes[0][0]:
        raise AssertionError(("linked label bindings differ", leas, reads, writes))
    labels = dict(zip(("read_fault", "read_fixup", "write_fault", "write_fixup"), leas))
    if not all(start <= at < start + size for at in labels.values()):
        raise AssertionError("copy labels leave the immutable export")
    # Independent GNU-as encodings are qualification oracles, never target
    # implementation inputs or fallback lowering.
    oracle = output / "encoding-oracle.S"
    oracle.write_text(".text\n.code64\n.global oracle_read,oracle_write,oracle_fixup,oracle_capture\n"
                      "oracle_read:\n movzbl (%r8),%eax\n"
                      "oracle_write:\n movb %al,(%r8)\n"
                      "oracle_fixup:\n testq %r10,%r10\n jz 1f\n clac\n1:\n"
                      "oracle_capture:\n pushq %rax\n pushq %rbx\n pushq %rcx\n pushq %rdx\n"
                      " pushq %rsi\n pushq %rdi\n pushq %rbp\n"
                      + "".join(f" pushq %r{i}\n" for i in range(8, 16))
                      + " movq %cr2,%rax\n pushq %rax\n movq %rsp,%r12\n")
    oracle_obj = output / "encoding-oracle.o"
    oracle_text = output / "encoding-oracle.bin"
    subprocess.run(["as", "--64", "-o", str(oracle_obj), str(oracle)], check=True)
    subprocess.run(["objcopy", "--dump-section", ".text=" + str(oracle_text), str(oracle_obj)], check=True)
    raw = oracle_text.read_bytes()
    if text[labels["read_fault"]:labels["read_fault"] + 4] != raw[:4]:
        raise AssertionError("native user load encoding differs")
    if text[labels["write_fault"]:labels["write_fault"] + 3] != raw[4:7]:
        raise AssertionError("native user store encoding differs")
    for name in ("read_fixup", "write_fixup"):
        if text[labels[name]:labels[name] + 8] != raw[7:15]:
            raise AssertionError((name, "conditional CLAC differs"))
    if text[pstart:pstart + len(raw) - 15] != raw[15:]:
        raise AssertionError("raw capture differs from independent architectural oracle")
    return dict(symbols=symbols, labels=labels,
                copy_relative_labels={key: value - start for key, value in labels.items()},
                native_text_sha256=digest(text), object_sha256=digest(path.read_bytes()),
                independent_encoding_oracle_sha256=digest(raw), no_swapgs=True,
                actual_hardware_execution=False)


def qualify(exe, base_exe, output, overlay):
    subject = SUBJECT.read_bytes()
    if subject != overlay.program():
        raise AssertionError("authored HIA subject differs from its exact profile")
    first = compile_object(exe, subject, output, "user-copy-1")
    if compile_object(exe, subject, output, "user-copy-2") != first:
        raise AssertionError("repeated native profile compilation differs")
    metadata = inspect_subject(output / "user-copy-1.o", output)
    compile_object(base_exe, subject, output, "old-compiler-refuses-copy", expected=2)
    decoded = subject.decode()
    controls = {
        "core-profile": decoded.replace(overlay.PROFILE, "hepta.hia.program.v8"),
        "kernel-profile": decoded.replace(overlay.PROFILE, "hepta.hia.program.kernel-tlb.v1"),
        "missing-pf-export": decoded.replace("exports(native_user_copy,native_pf_copy)", "exports(native_user_copy)"),
        "reversed-exports": decoded.replace("exports(native_user_copy,native_pf_copy)", "exports(native_pf_copy,native_user_copy)"),
        "copy-returns-unit": decoded.replace("-> (u64)", "-> ()", 1),
        "copy-parameter-type": decoded.replace("context:u64", "context:u32"),
        "copy-argument-order": decoded.replace("copy_return(context,user,count,direction)", "copy_return(context,user,direction,count)"),
        "copy-extra-effect": decoded.replace("effects(privilege,read,write,trap)", "effects(privilege,atomic,read,write,trap)", 1),
        "copy-missing-effect": decoded.replace("effects(privilege,read,write,trap)", "effects(privilege,read,trap)", 1),
        "ordinary-ret": decoded.replace("trap user", "ret()", 1),
        "wrong-sentinel": decoded.replace("trap user", "trap bounds", 1),
        "extra-copy-operation": decoded.replace("  _ = x86.user.copy_return", '  dummy:u64 = const() {"value":0}\n  _ = x86.user.copy_return', 1),
        "missing-handler": decoded[:decoded.index("fn native_pf_copy")],
    }
    for name, source in controls.items():
        compile_object(exe, source.encode(), output, "refuse-" + name, expected=2)
    unchanged = {}
    for name in ("x86_native_irq_entry", "x86_native_kernel_frame", "x86_native_percpu_irq", "x86_iret_user"):
        data = (ROOT / "src" / (name + ".hepta")).read_bytes()
        old = compile_object(base_exe, data, output, "base-" + name)
        new = compile_object(exe, data, output, "extended-" + name)
        if old != new:
            raise AssertionError(("existing kernel profile object changed", name))
        unchanged[name] = dict(source_sha256=digest(data), object_sha256=digest(new))
    return dict(metadata, profile=overlay.PROFILE, source_sha256=digest(subject),
                refusals=sorted(controls), empty_path_identical_compiles=2,
                existing_profile_objects_unchanged=unchanged)


def validate_compiler(directory):
    lock = json.loads(LOCK.read_text())
    report = json.loads((directory / "report.json").read_text())
    if lock["schema"] != "heptakernel.hia-user-copy-toolchain-lock.v1" or report["status"] != "PASS":
        raise RuntimeError("wrong user-copy qualification")
    observed = {}
    for name, expected in (("candidate.hepta", lock["compiler_source_sha256"]),
                           *((n, lock["compiler_sha256"]) for n in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")),
                           *((f"B{i}.image.bin", lock["B1_B2_B3_sha256"]) for i in (1, 2, 3))):
        actual = digest((directory / name).read_bytes())
        if actual != expected:
            raise RuntimeError("user-copy compiler identity mismatch: " + name)
        observed[name] = actual
    if digest(OVERLAY.read_bytes()) != lock["overlay_sha256"] or digest(BASE_LOCK.read_bytes()) != lock["base_lock_sha256"]:
        raise RuntimeError("user-copy frozen author/base lock changed")
    return dict(profile=lock["profile"], commit=lock["commit"], artifacts=observed,
                lock_sha256=digest(LOCK.read_bytes()), report_sha256=digest((directory / "report.json").read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--base-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qualification-only", action="store_true")
    args = parser.parse_args()
    upstream_root, output = args.root.resolve(), args.output.resolve()
    if output.exists():
        raise SystemExit("Use a fresh output; preserve earlier attempts")
    if any(key.startswith("HEPTA_HIA_") for key in os.environ):
        raise SystemExit("Run without HEPTA_HIA_ owner selectors")
    base = json.loads(BASE_LOCK.read_text())
    identity = source_identity(upstream_root, base["commit"])
    base_exe = args.base_compiler_dir.resolve() / base["compiler"]
    if digest(base_exe.read_bytes()) != base["compiler_sha256"]:
        raise RuntimeError("wrong pinned kernel producer")
    frozen_paths = [OVERLAY, Path(__file__).resolve(), SUBJECT,
                    *sorted((ROOT / "compatibility").glob("hia-*-toolchain-lock.json")),
                    ROOT / "src/x86_native_pf_user.hepta", ROOT / "tools/hia_pf_user_overlay.py"]
    frozen = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in frozen_paths}
    overlay = load_overlay()
    sys.path.insert(0, str(upstream_root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    source, shape = overlay.candidate_source(upstream)
    output.parent.mkdir(parents=True, exist_ok=True)
    receipt = dict(schema="heptakernel.hia-user-copy-bootstrap.v1", status="FAIL", source=identity,
                   frozen_inputs=frozen, shape=shape, actual_hardware_execution=False)
    try:
        with (output.parent / (output.name + ".bootstrap.log")).open("w") as stream, \
                contextlib.redirect_stdout(stream), patch.object(upstream, "candidate_source", lambda: (source, shape)), \
                patch.multiple(upstream, CANDIDATE_INSTRUCTIONS=overlay.INSTRUCTION_CAPACITY,
                               CANDIDATE_BLOCKS=overlay.BLOCK_CAPACITY,
                               CANDIDATE_RELOCATIONS=overlay.RELOCATION_CAPACITY):
            upstream.run(output)
        report = json.loads((output / "report.json").read_text())
        report["user_copy"] = qualify(output / "compiler-rebuilt-2", base_exe, output, overlay)
        report["base_source"] = identity
        report["frozen_inputs"] = frozen
        report["hardware_execution_pending"] = True
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if source_identity(upstream_root, base["commit"]) != identity:
            raise RuntimeError("pinned upstream source changed")
        for path, expected in frozen.items():
            if digest((ROOT / path).read_bytes()) != expected:
                raise RuntimeError("qualification input changed: " + path)
        if not args.qualification_only:
            receipt["compiler"] = validate_compiler(output)
        receipt.update(status="PASS", report_sha256=digest((output / "report.json").read_bytes()))
    except BaseException as error:
        receipt["error"] = repr(error)
        raise
    finally:
        output.mkdir(parents=True, exist_ok=True)
        (output / "user-copy-bootstrap-report.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
