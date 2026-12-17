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
             "vm-views-compiler-dir", "user-views-compiler-dir", "anoncall-compiler-dir", "bootcall-compiler-dir",
             "tls-snapshot-compiler", "kernel-tls-compiler-report", "tlscall-compiler-dir")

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
    controls = []
    for name in ("missing-proof", "altered-proof-bound", "candidate-proof", "missing-policy-input"):
        changed = copy.deepcopy(build)
        if name == "missing-proof":
            del changed["boot_stack_proof"]
        elif name == "altered-proof-bound":
            changed["boot_stack_proof"]["maximum_stack_bytes"] += 8
        elif name == "candidate-proof":
            changed["boot_stack_proof"]["candidate_only"] = True
        else:
            del changed["source_inputs"]["compatibility/disk-init-boot-stack-abi.json"]
        try:
            runtime.verify_runtime(changed)
        except (AssertionError, KeyError) as error:
            controls.append(dict(name=name, status="REJECT", exception_type=type(error).__name__))
        else:
            raise AssertionError(("modified mandatory proof was accepted", name))
    return controls

def profile_readback_controls(build: dict, output: Path) -> list[dict]:
    """Reject schema confusion against the complete original ELF metadata."""
    selected = runtime.profile(build)
    controls = []
    names = ["unknown-build-schema", "wrong-native-schema", "wrong-native-count",
             "raw-prefix-order", "raw-tail-omitted"]
    if selected.NATIVE_OBJECT_COUNT == 105:
        names += ["authentic104-report-over105-image", "missing105-inventory",
                  "altered105-inventory-receipt"]
    else:
        assert selected.NATIVE_OBJECT_COUNT == 104
        names += ["old104-native-cannot-claim105"]
    for name in names:
        changed = copy.deepcopy(build)
        if name == "unknown-build-schema":
            changed["schema"] = "heptakernel.disk-init-unknown-runtime-build.v1"
        elif name == "wrong-native-schema":
            changed["native"]["schema"] += ".unrecognized"
        elif name == "wrong-native-count":
            changed["native"]["linked_object_count"] += 1
        elif name == "raw-prefix-order":
            for key in ("object_paths", "object_sha256"):
                changed["native"][key][0], changed["native"][key][1] = (
                    changed["native"][key][1], changed["native"][key][0])
        elif name == "raw-tail-omitted":
            for key in ("object_paths", "object_sha256"):
                changed["native"][key].pop()
        elif name == "authentic104-report-over105-image":
            changed["native"] = selected.native.read_preserved_runtime(build["native"])
            changed["schema"] = "heptakernel.disk-init-runtime-build.v1"
            changed["native_linked_object_count"] = 104
            assert changed["native"]["schema"] == runtime.native.SCHEMA
            assert changed["native"]["linked_object_count"] == 104
        elif name == "missing105-inventory":
            del changed["executable"]["nonblock_metadata_inventory"]
        elif name == "altered105-inventory-receipt":
            changed["executable"]["nonblock_metadata_inventory"]["sha256"] = "0" * 64
        else:
            assert name == "old104-native-cannot-claim105"
            changed["schema"] = "heptakernel.disk-init-nonblock-runtime-build.v1"
            changed["native_linked_object_count"] = 105
        write_json(output / ("profile-control-" + name + ".json"), changed)
        try:
            runtime.profile(changed)
        except (AssertionError, KeyError, ValueError) as error:
            controls.append(dict(name=name, status="REJECT",
                exception_type=type(error).__name__, error=str(error),
                changed_images_executed=0, qualification_claimed=False))
        else:
            raise AssertionError(("profile confusion was accepted", name))
    assert len(controls) == (8 if selected.NATIVE_OBJECT_COUNT == 105 else 6)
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
        original = json.loads((cache / "report.json").read_bytes())
        selected_profile = runtime.profile(original)
        builder_path = Path(selected_profile.__file__).resolve()
        wrapper_path = selected_profile.WRAPPER
        sources = {p: sha(p.read_bytes()) for p in
                   {Path(__file__).resolve(), Path(runtime.__file__).resolve(),
                    wrapper_path, builder_path}}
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
        invoke([sys.executable, "-B", str(wrapper_path),
                *arguments, "--output", str(cache)], output, "repeat-build")
        assert (cache / "current").resolve() == selected
        assert sorted(p.name for p in (cache / "revisions").iterdir()) == revisions
        assert {name: os.readlink(cache / name) for name in links} == links
        for name, data in before.items():
            actual = (cache / name).read_bytes()
            assert actual == data, name
            (output / ("after-" + name)).write_bytes(actual)
        invoke([sys.executable, "-B", str(builder_path),
                "--verify-only", str(cache / "report.json")], output, "stable-report")
        build = json.loads(before["report.json"])
        assert build == original
        proof_controls = proof_readback_controls(build)
        profile_controls = profile_readback_controls(build, output)
        assert (cache / "kernel-multiboot.elf").resolve() == Path(build["executable"]["image"]["path"])
        assert (cache / "kernel.elf").resolve() == Path(build["executable"]["linked"]["path"])
        assert all(sha(path.read_bytes()) == digest for path, digest in sources.items())
        report.update(status="PASS", selected_build_report=str(selected / "report.json"),
                      selected_revision_unchanged=True, no_new_build_revision=True,
                      complete_reports_and_images_unchanged=True, stable_symlinks=links,
                      boot_stack_proof_recomputed=True, same_process_positive_readback=True,
                      proof_readback_controls=proof_controls,
                      profile_readback_controls=profile_controls,
                      selected_profile_schema=build["schema"],
                      selected_profile_objects=selected_profile.NATIVE_OBJECT_COUNT,
                      complete_metadata_profile_authentication_required=True,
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

