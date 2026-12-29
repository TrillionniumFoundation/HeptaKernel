#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged 101-object builder and proof verifier, then compare retained bytes."""
from pathlib import Path
import argparse, hashlib, json, os, struct, subprocess, sys, time
assert __debug__ and not sys.flags.optimize
COMPILERS = {
 "core-compiler": ("core", "native-compiler-rebuilt-2"),
 "kernel-compiler-dir": ("kernel", None),
 "views-compiler-dir": ("views", None),
 "subviews-compiler-dir": ("subviews", None),
 "disjoint-compiler-dir": ("disjoint", None),
 "capture-compiler-dir": ("capture", None),
 "user-frame-compiler-dir": ("user-frame", None),
 "irq-compiler-dir": ("irq", None),
 "vm-views-compiler-dir": ("vm-views", None),
 "user-views-compiler-dir": ("user-views", None),
 "anoncall-compiler-dir": ("anoncall", None),
 "bootcall-compiler-dir": ("bootcall", None),
 "timercall-compiler-dir": ("timercall", None)}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write_json(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")

def elf_parts(raw):
    assert raw[:4] == b"\x7fELF" and raw[5] == 1
    bits = raw[4]
    assert bits in (1, 2)
    header = struct.unpack_from("<16sHHIIIIIHHHHHH" if bits == 1 else "<16sHHIQQQIHHHHHH", raw)
    _, kind, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, names_index = header
    loads = []
    for index in range(phnum):
        at = phoff + index * phsize
        if bits == 1:
            ptype, offset, va, pa, filesz, memsz, permissions, align = struct.unpack_from("<IIIIIIII", raw, at)
        else:
            ptype, permissions, offset, va, pa, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", raw, at)
        if ptype == 1:
            assert offset + filesz <= len(raw)
            loads.append(dict(vaddr=va, paddr=pa, filesz=filesz, memsz=memsz, flags=permissions,
                              align=align, sha256=sha(raw[offset:offset+filesz])))
    sections = []
    fmt = "<IIIIIIIIII" if bits == 1 else "<IIQQQQIIQQ"
    for index in range(shnum):
        sections.append(struct.unpack_from(fmt, raw, shoff + index * shsize))
    names = b""
    if sections:
        row = sections[names_index]
        names = raw[row[4]:row[4]+row[5]]
    result = {}
    for row in sections:
        name = names[row[0]:].split(b"\0", 1)[0].decode("utf-8", "strict")
        payload = b"" if row[1] == 8 else raw[row[4]:row[4]+row[5]]
        assert row[1] == 8 or len(payload) == row[5]
        result[name] = dict(type=row[1], flags=row[2], address=row[3], bytes=row[5],
                           sha256=sha(payload), alignment=row[8])
    return dict(bits=32 if bits == 1 else 64, kind=kind, machine=machine, version=version,
                entry=entry, flags=flags, loads=loads, sections=result)

def compare_file(old, new):
    a, b = Path(old).read_bytes(), Path(new).read_bytes()
    pa, pb = elf_parts(a), elf_parts(b)
    section_names = sorted(set(pa["sections"]) | set(pb["sections"]))
    changed = {name: dict(before=pa["sections"].get(name), after=pb["sections"].get(name))
               for name in section_names if pa["sections"].get(name) != pb["sections"].get(name)}
    offsets = []
    if a != b:
        for index, (left, right) in enumerate(zip(a, b)):
            if left != right:
                offsets.append(dict(offset=index, before=left, after=right))
                if len(offsets) == 32:
                    break
    return dict(before=identity(old), after=identity(new), complete_bytes_equal=a == b,
        text_equal=pa["sections"].get(".text") == pb["sections"].get(".text"),
        load_segments_equal=pa["loads"] == pb["loads"],
        header_geometry_equal={key: pa[key] for key in ("bits", "kind", "machine", "entry", "flags")} ==
                              {key: pb[key] for key in ("bits", "kind", "machine", "entry", "flags")},
        differing_sections=changed, first_different_bytes=offsets,
        before_load_segments=pa["loads"], after_load_segments=pb["loads"])

def compare_reports(old_path, new_path, repo, changed_sources):
    before = json.loads(Path(old_path).read_bytes())
    after = json.loads(Path(new_path).read_bytes())
    for report in (before, after):
        assert report["status"] == "BUILT" and report["native_linked_object_count"] == 101
        assert report["runtime_qualified"] is False
        assert len(report["native"]["object_paths"]) == len(report["native"]["object_sha256"]) == 101
        assert report["all_sources_and_tools_reread"] is True
    objects = []
    for index, (old, new, old_sha, new_sha) in enumerate(zip(
            before["native"]["object_paths"], after["native"]["object_paths"],
            before["native"]["object_sha256"], after["native"]["object_sha256"], strict=True)):
        row = compare_file(old, new)
        assert row["before"]["sha256"] == old_sha and row["after"]["sha256"] == new_sha
        row["index"] = index
        objects.append(row)
    images = {}
    for key in ("linked", "image"):
        old, new = before["executable"][key], after["executable"][key]
        assert identity(old["path"]) == old and identity(new["path"]) == new
        images[key] = compare_file(old["path"], new["path"])
    old_sources, new_sources = before["source_inputs"], after["source_inputs"]
    added = sorted(set(new_sources) - set(old_sources))
    removed = sorted(set(old_sources) - set(new_sources))
    changed = sorted(relative for relative in set(old_sources) & set(new_sources)
                     if old_sources[relative]["sha256"] != new_sources[relative]["sha256"])
    assert added == ["tools/hia_python_imports.py"] and not removed
    assert changed == sorted(changed_sources)
    for relative, row in new_sources.items():
        assert identity(row["path"]) == row
        assert Path(row["path"]) == repo / relative
        frozen = Path(after["output"]) / "inputs" / relative
        retained = identity(frozen)
        assert retained["bytes"] == row["bytes"] and retained["sha256"] == row["sha256"]
    for relative, row in old_sources.items():
        frozen = Path(before["output"]) / "inputs" / relative
        retained = identity(frozen)
        assert retained["bytes"] == row["bytes"] and retained["sha256"] == row["sha256"]
    return dict(schema="heptakernel.import-cache-runtime-byte-comparison.v1",
        baseline_report=identity(old_path), rebuilt_report=identity(new_path),
        object_count=101, objects=objects, images=images,
        all_complete_objects_equal=all(row["complete_bytes_equal"] for row in objects),
        all_object_text_equal=all(row["text_equal"] for row in objects),
        all_complete_images_equal=all(row["complete_bytes_equal"] for row in images.values()),
        all_image_load_segments_equal=all(row["load_segments_equal"] for row in images.values()),
        source_members_added=added, source_members_removed=removed, source_bytes_changed=changed,
        baseline_source_count=len(old_sources), rebuilt_source_count=len(new_sources),
        original_report_and_frozen_inputs_rewritten=False, guest_executions=0, privileged_executions=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "profiles", "baseline-report", "patch-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    repo, profiles, output = (path.resolve() for path in (args.repo, args.profiles, args.output))
    assert not output.exists()
    output.mkdir(parents=True)
    temporary = output / "tmp"
    temporary.mkdir()
    env = dict(os.environ, TMPDIR=str(temporary), PYTHONUNBUFFERED="1")
    patch = json.loads(args.patch_report.read_bytes())
    changed_sources = [row["path"] for row in patch["files"]]
    source_before = {relative: identity(repo / relative)
                     for relative in [*changed_sources, "tools/hia_python_imports.py", "tools/build_disk_init_runtime.py"]}
    baseline_before = identity(args.baseline_report)
    result = dict(schema="heptakernel.import-cache-full-runtime-build.v1", status="BUILDING",
        repo=str(repo), output=str(output), baseline_report=baseline_before, source_before=source_before,
        original_cli_preserved=True, steps=[], guest_executions=0, privileged_executions=0,
        acceptance_credit_changed=False, runtime_qualified=False, full_linux_acceptance="HOLD")
    def execute(label, argv):
        out, err = output / (label + ".stdout"), output / (label + ".stderr")
        wall = time.perf_counter_ns()
        with out.open("xb") as stdout, err.open("xb") as stderr:
            process = subprocess.run(argv, cwd=repo, env=env, stdout=stdout, stderr=stderr, timeout=7200)
        elapsed = time.perf_counter_ns() - wall
        step = dict(label=label, argv=argv, cwd=str(repo), returncode=process.returncode,
            wall_ns=elapsed, stdout=identity(out), stderr=identity(err))
        result["steps"].append(step)
        write_json(output / (label + "-receipt.json"), step)
        print(json.dumps(dict(stage=label, returncode=process.returncode, wall_seconds=elapsed / 1e9),
                         sort_keys=True), flush=True)
        assert process.returncode == 0, (label, process.returncode, err.read_text()[-8000:])
    try:
        command = [sys.executable, "-I", "-S", "-B", "tools/build_disk_init_runtime.py"]
        for flag, (profile, binary) in COMPILERS.items():
            path = profiles / profile
            if binary:
                path /= binary
            assert path.exists()
            command.extend(["--" + flag, str(path)])
        runtime = output / "runtime"
        command.extend(["--output", str(runtime)])
        execute("build", command)
        report_path = runtime / "report.json"
        built = json.loads(report_path.read_bytes())
        assert built["status"] == "BUILT" and built["native_linked_object_count"] == 101
        result["runtime_report"] = identity(report_path)
        execute("verify", [sys.executable, "-I", "-S", "-B", "tools/build_disk_init_runtime.py",
                           "--verify-only", str(report_path)])
        comparison = compare_reports(args.baseline_report, report_path, repo, changed_sources)
        write_json(output / "comparison.json", comparison)
        result["comparison"] = identity(output / "comparison.json")
        result["all_complete_objects_equal"] = comparison["all_complete_objects_equal"]
        result["all_complete_images_equal"] = comparison["all_complete_images_equal"]
        result["all_image_load_segments_equal"] = comparison["all_image_load_segments_equal"]
        assert identity(args.baseline_report) == baseline_before
        assert source_before == {relative: identity(repo / relative) for relative in source_before}
        assert identity(report_path) == result["runtime_report"], "verify-only changed its input report"
        result["status"] = "PASS" if comparison["all_complete_objects_equal"] and comparison["all_complete_images_equal"] else "DIFFERENT"
        result["source_identities_reread"] = True
        result["original_full_builder_gates_passed"] = True
        result["separate_original_verify_only_passed"] = True
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", result)
    print(json.dumps(dict(status=result["status"], report=str(output / "report.json"),
        objects_equal=result["all_complete_objects_equal"], images_equal=result["all_complete_images_equal"]),
        sort_keys=True), flush=True)
    if result["status"] != "PASS":
        raise SystemExit(2)

if __name__ == "__main__":
    main()
