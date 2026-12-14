#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify repeat builds and stable executable/report publication without QEMU."""
from __future__ import annotations
import argparse, copy, hashlib, json, os, subprocess, sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Build-cache qualification requires assertions; disable optimization")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_runtime as runtime
COMPILERS = ("core-compiler", "kernel-compiler-dir", "views-compiler-dir",
             "subviews-compiler-dir", "disjoint-compiler-dir",
             "capture-compiler-dir", "user-frame-compiler-dir", "irq-compiler-dir",
             "vm-views-compiler-dir", "user-views-compiler-dir", "anoncall-compiler-dir", "bootcall-compiler-dir", "compact-compiler-dir")

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def invoke(command: list[str], output: Path, name: str) -> None:
    write_json(output / (name + ".command.json"), command)
    with (output / (name + ".stdout")).open("wb") as stdout, \
         (output / (name + ".stderr")).open("wb") as stderr:
        result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, timeout=1800)
    write_json(output / (name + ".status.json"), {"exit_code": result.returncode})
    assert result.returncode == 0, (name, result.returncode)

def proof_readback_controls(build: dict) -> list[dict]:
    """The cache may reuse only a report whose mandatory proof is recomputed."""
    runtime.verify_runtime(build)
    assert build["boot_stack_bytes"] == 65536
    assert build["boot_stack_synchronous_bound_required"] is True
    assert build["boot_stack_proof"]["candidate_only"] is False
    assert build["fault_stack_bytes"] == 16384 and build["fault_stack_synchronous_bound_required"] is True
    assert build["fault_stack_proof"]["fatal_path_kind"] == "hia-stop-start-v1"
    assert build["fault_stack_proof"]["schema"] == "heptakernel.disk-init-fault-stack-proof.v2"
    assert build["fault_stack_proof"]["actual_publication_kind"] == "hia-fault-publish-v1"
    assert build["fault_stack_proof"]["capture_stack_bytes"] == 208
    assert build["fault_stack_proof"]["publisher_transitive_bound_bytes"] > 0
    assert build["fault_stack_proof"]["sequential_native_call_peaks_combined_by_maximum"] is True
    assert build["syscall_stack_bytes"] == 262144 and build["syscall_exit_stack_bound_required"] is True
    assert build["syscall_exit_stack_proof"]["actual_exit_kind"] == "hia-exit-publish-v1"
    assert build["syscall_exit_stack_proof"]["actual_callback_kind"] == "hia-callback-observe-v1"
    assert build["syscall_exit_stack_proof"]["observer_transitive_bound_bytes"] > 0
    assert build["syscall_exit_stack_proof"]["actual_nonblock_kind"] == "hia-nonblock-bracket-v1"
    assert build["syscall_exit_stack_proof"]["nonblock_begin_transitive_bound_bytes"] > 0
    assert build["syscall_exit_stack_proof"]["nonblock_end_transitive_bound_bytes"] > 0
    assert build["syscall_exit_stack_proof"]["schema"] == "heptakernel.disk-init-syscall-exit-stack-proof.v4"
    assert build["syscall_exit_stack_proof"]["actual_completion_kind"] == "hia-callback-finish-v1"
    assert build["syscall_exit_stack_proof"]["completion_transitive_bound_bytes"] > 0
    assert build["syscall_exit_stack_proof"]["normal_callback_ret_bound"] is True
    assert build["syscall_exit_stack_proof"]["completion_binding"]["derived_after_ret_bytes"] == 160
    controls = []
    for name in ("missing-proof", "altered-proof-bound", "candidate-proof", "missing-policy-input",
                 "missing-fault-proof", "altered-fault-bound", "wrong-fault-path-kind", "missing-fault-policy-input",
                 "missing-syscall-proof", "altered-syscall-bound", "wrong-syscall-path-kind", "missing-syscall-policy-input", "wrong-callback-prefix-kind", "wrong-nonblock-interval-kind",
                 "wrong-fault-publication-kind", "missing-fault-publisher-bound", "altered-fault-capture-debt",
                 "reused-standalone-fault-bound", "missing-fault-publication-policy-input",
                 "wrong-completion-kind", "missing-completion-bound", "wrong-completion-return-value",
                 "missing-completion-policy-input"):
        changed = copy.deepcopy(build)
        if name == "missing-proof":
            del changed["boot_stack_proof"]
        elif name == "altered-proof-bound":
            changed["boot_stack_proof"]["maximum_stack_bytes"] += 8
        elif name == "candidate-proof":
            changed["boot_stack_proof"]["candidate_only"] = True
        elif name == "missing-policy-input":
            del changed["source_inputs"]["compatibility/disk-init-boot-stack-abi.json"]
        elif name == "missing-fault-proof":
            del changed["fault_stack_proof"]
        elif name == "altered-fault-bound":
            changed["fault_stack_proof"]["maximum_stack_bytes"] += 8
        elif name == "wrong-fault-path-kind":
            changed["fault_stack_proof"]["fatal_path_kind"] = "original-direct-stop-report-v1"
        elif name == "missing-fault-policy-input":
            del changed["source_inputs"]["compatibility/disk-init-fault-stack-abi.json"]
        elif name == "wrong-fault-publication-kind":
            changed["fault_stack_proof"]["actual_publication_kind"] = "original-assembly-fault-publication-v1"
        elif name == "missing-fault-publisher-bound":
            del changed["fault_stack_proof"]["publisher_transitive_bound_bytes"]
        elif name == "altered-fault-capture-debt":
            changed["fault_stack_proof"]["capture_stack_bytes"] = 176
        elif name == "reused-standalone-fault-bound":
            changed["fault_stack_proof"]["standalone_bound_reused"] = True
        elif name == "missing-fault-publication-policy-input":
            del changed["source_inputs"]["compatibility/disk-init-fault-publication-stack-abi.json"]
        elif name == "missing-syscall-proof":
            del changed["syscall_exit_stack_proof"]
        elif name == "altered-syscall-bound":
            changed["syscall_exit_stack_proof"]["maximum_stack_bytes"] += 8
        elif name == "wrong-syscall-path-kind":
            changed["syscall_exit_stack_proof"]["actual_exit_kind"] = "original-assembly-publication-v1"
        elif name == "wrong-nonblock-interval-kind":
            changed["syscall_exit_stack_proof"]["actual_nonblock_kind"] = "original-direct-frame-v1"
        elif name == "wrong-completion-kind":
            changed["syscall_exit_stack_proof"]["actual_completion_kind"] = "original-assembly-completion-v1"
        elif name == "missing-completion-bound":
            del changed["syscall_exit_stack_proof"]["completion_transitive_bound_bytes"]
        elif name == "wrong-completion-return-value":
            changed["syscall_exit_stack_proof"]["completion_binding"]["architectural_return_source"] = "component_status"
        elif name == "missing-completion-policy-input":
            del changed["source_inputs"]["compatibility/disk-init-callback-finish-stack-abi.json"]
        elif name == "wrong-callback-prefix-kind":
            changed["syscall_exit_stack_proof"]["actual_callback_kind"] = "original-assembly-observation-v1"
        else:
            del changed["source_inputs"]["compatibility/disk-init-syscall-exit-stack-abi.json"]
        try:
            runtime.verify_runtime(changed)
        except (AssertionError, KeyError) as error:
            controls.append(dict(name=name, status="REJECT", exception_type=type(error).__name__))
        else:
            raise AssertionError(("modified mandatory proof was accepted", name))
    assert len(controls) == 23
    return controls

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--runtime-cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cache, output = args.runtime_cache.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.disk-init-build-cache-test.v1", status="FAIL",
                  runtime_qualified=False, qemu_boots=0, failure_injection_qualified=False,
                  power_loss_durability_qualified=False, output=str(output))
    try:
        sources = {p: sha(p.read_bytes()) for p in
                   (Path(__file__).resolve(), ROOT / "tools/ensure_disk_init_runtime.py",
                    ROOT / "tools/build_disk_init_runtime.py")}
        for path, digest in sources.items():
            data = path.read_bytes()
            assert sha(data) == digest
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        selected = (cache / "current").resolve()
        assert selected.is_relative_to(cache / "revisions")
        revisions = sorted(p.name for p in (cache / "revisions").iterdir())
        names = ("report.json", "kernel-multiboot.elf", "kernel.elf")
        before = {name: (cache / name).read_bytes() for name in names}
        links = {name: os.readlink(cache / name) for name in ("current", *names)}
        assert json.loads(before["report.json"])["status"] == "BUILT"
        assert json.loads(before["report.json"])["runtime_qualified"] is False
        for name, data in before.items():
            (output / ("before-" + name)).write_bytes(data)
        arguments = [value for name in COMPILERS
                     for value in ("--" + name, getattr(args, name.replace("-", "_")))]
        invoke([sys.executable, "-B", str(ROOT / "tools/ensure_disk_init_runtime.py"),
                *arguments, "--output", str(cache)], output, "repeat-build")
        assert (cache / "current").resolve() == selected
        assert sorted(p.name for p in (cache / "revisions").iterdir()) == revisions
        assert {name: os.readlink(cache / name) for name in links} == links
        for name, data in before.items():
            actual = (cache / name).read_bytes()
            assert actual == data, name
            (output / ("after-" + name)).write_bytes(actual)
        invoke([sys.executable, "-B", str(ROOT / "tools/build_disk_init_runtime.py"),
                "--verify-only", str(cache / "report.json")], output, "stable-report")
        build = json.loads(before["report.json"])
        proof_controls = proof_readback_controls(build)
        assert (cache / "kernel-multiboot.elf").resolve() == Path(build["executable"]["image"]["path"])
        assert (cache / "kernel.elf").resolve() == Path(build["executable"]["linked"]["path"])
        assert all(sha(path.read_bytes()) == digest for path, digest in sources.items())
        report.update(status="PASS", selected_build_report=str(selected / "report.json"),
                      selected_revision_unchanged=True, no_new_build_revision=True,
                      complete_reports_and_images_unchanged=True, stable_symlinks=links,
                      boot_stack_proof_recomputed=True, fault_stack_proof_recomputed=True,
                      syscall_exit_stack_proof_recomputed=True,
                      mandatory_stack_proofs=['boot','fault','syscall-exit'], same_process_positive_readback=True,
                      proof_readback_controls=proof_controls,
                      revisions=revisions, image=build["executable"]["image"],
                      identities={name: dict(bytes=len(data), sha256=sha(data))
                                  for name, data in before.items()},
                      source_inputs={str(path.relative_to(ROOT)): digest
                                     for path, digest in sources.items()})
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
                      ("status", "runtime_qualified", "qemu_boots", "image")}))

if __name__ == "__main__":
    main()
