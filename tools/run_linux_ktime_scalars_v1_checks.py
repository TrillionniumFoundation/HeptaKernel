#!/usr/bin/env python3
"""Run the frozen fourteen ktime-scalar source controls in a bounded private stage."""
from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import sysconfig
import traceback
import unittest

SOURCE_COMMIT = "d5a603a5e00e6ea2c7425b076246d3bf375648bd"
SCHEMA = "heptakernel.linux-ktime-scalars-v1-source-entry.v1"
TEST_PATH = "tests/test_linux_ktime_scalars_v1.py"
EXPECTED_TESTS = 14
EXPECTED_VECTORS = 14092
IDENTITY_FIELDS = ("bytes", "mode", "sha256", "git_blob")
FORBIDDEN = {"subprocess.Popen", "os.system", "os.posix_spawn", "os.posix_spawnp",
             "os.exec", "os.fork", "os.forkpty", "pty.spawn",
             "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"}
SOURCE_PINS = {
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  "compatibility/native-linux-ktime-scalars-v1-abi.json": {
    "bytes": 4997,
    "sha256": "4a874fa46e3f023c9b696edae9743bb98bbf6c573902057d65cb4936e52c6ead",
    "git_blob": "db53b63968888966b05b504a4b0081ac9ae5b19f",
    "mode": 420
  },
  "compatibility/native-linux-ktime-scalars-v1-linux-source-lock.json": {
    "bytes": 8522,
    "sha256": "410c506aa036b134783ba1d8affd847ec345f89569dfa164c29391c227e92c44",
    "git_blob": "02b82bee527d9b06529cd92e5006e4a70d8db243",
    "mode": 420
  },
  "docs/native-linux-ktime-scalars-v1.md": {
    "bytes": 5629,
    "sha256": "32e62de8d0911b455eb1ded37ac34a5fdbd0063d8cd8c8a2b655df06a3c5837f",
    "git_blob": "d2a2c64271e44f856a86964703dacc4ca72a742d",
    "mode": 420
  },
  "src/linux_jiffies64_v1.hepta": {
    "bytes": 1644,
    "sha256": "3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617",
    "git_blob": "45f81a6886c901ea9670fdbd97473873f5a56794",
    "mode": 420
  },
  "src/linux_ktime_scalars_v1.hepta": {
    "bytes": 2164,
    "sha256": "575fa928aedcb307fe86925616880757de759aad5b28561bcd8addaa62fe8e21",
    "git_blob": "e7725df0953c87efdb0219b11d1d778c532d70e6",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420
  },
  "tests/linux_ktime_scalars_v1_cases.py": {
    "bytes": 2290,
    "sha256": "1b9df34ad9480b120c227789e79a18251b3f32dace4e4406929ad02c753b8f91",
    "git_blob": "e6343b6fb16cda75a67da79ded394852daa1b84b",
    "mode": 420
  },
  "tests/linux_ktime_scalars_v1_reference.py": {
    "bytes": 1775,
    "sha256": "8386900976d0db1ec72ca5d74eb3f2300f1ed75b5dd73d88069548f5e8048b39",
    "git_blob": "d055904cae5abe2ad0c3c1d1876dc526338742e4",
    "mode": 420
  },
  "tests/linux_ktime_scalars_v1_text.py": {
    "bytes": 5239,
    "sha256": "5a7ebf741a7948dd62191a3097d1780ee8147054b1708353857c7f8b15e299a9",
    "git_blob": "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420
  },
  "tests/test_linux_ktime_scalars_v1.py": {
    "bytes": 13084,
    "sha256": "0fe00bab71ece81771f23d3719daf85aada9db52e4ad71f5c150355a514ad21a",
    "git_blob": "49d9f205fa5e795acd573e2f4672b52e22ae5bb0",
    "mode": 420
  },
  "tools/author_linux_ktime_scalars_v1.py": {
    "bytes": 17035,
    "sha256": "2c538056ac99820649dd4473632556e10d9560856a152988512871a015f93da3",
    "git_blob": "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e",
    "mode": 420
  }
}


def under(path, directory):
    return path == directory or directory in path.parents


def identity(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("regular single-path input required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode):
        raise ValueError("file changed while reading: " + str(path))
    return {"path": str(path), "bytes": len(raw), "mode": stat.S_IMODE(after.st_mode),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def emit_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return identity(path)


def require_root_output(root, output):
    if not root.is_absolute() or root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("absolute canonical checkout root required")
    if not output.is_absolute() or output.resolve(strict=False) != output:
        raise ValueError("absolute canonical output required")
    if output.exists() or output.is_symlink() or under(output, root) or under(root, output):
        raise ValueError("fresh output outside and disjoint from checkout required")
    return root, output


def read_inputs(root):
    if len(SOURCE_PINS) != 22:
        raise ValueError("exact twenty-two input inventory")
    identities, buffers = {}, {}
    for name, pin in sorted(SOURCE_PINS.items()):
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("relative input name required")
        path = root / relative
        if path.resolve(strict=True) != path:
            raise ValueError("input path alias: " + name)
        row = identity(path)
        if {key: row[key] for key in IDENTITY_FIELDS} != pin:
            raise ValueError("published input identity differs: " + name)
        raw = path.read_bytes()
        if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError("source changed before staging: " + name)
        identities[name], buffers[name] = row, raw
    return identities, buffers


def inventory(stage):
    found = set()
    for path in stage.rglob("*"):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode) or path.is_symlink():
            raise ValueError("stage must contain only directories and regular files")
        found.add(path.relative_to(stage).as_posix())
    if found != set(SOURCE_PINS):
        raise ValueError("stage inventory differs from exact twenty-two files")
    return found


def copy_stage(original, stage, before, buffers):
    stage.mkdir(mode=0o700)
    for name, raw in sorted(buffers.items()):
        destination = stage / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(raw)
        destination.chmod(before[name]["mode"])
        if destination.read_bytes() != raw or (original / name).read_bytes() != raw:
            raise ValueError("source/stage full bytes differ: " + name)
        if stat.S_IMODE(destination.stat().st_mode) != before[name]["mode"]:
            raise ValueError("stage mode differs: " + name)
    inventory(stage)
    staged, _ = read_inputs(stage)
    return staged


def exact_tests(source):
    tree = ast.parse(source)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
               and node.name == "KtimeScalarsTests"]
    if len(classes) != 1:
        raise ValueError("original test class missing")
    names = [node.name for node in classes[0].body if isinstance(node, ast.FunctionDef)
             and node.name.startswith("test_")]
    if len(names) != len(set(names)) or len(names) != EXPECTED_TESTS:
        raise ValueError("original fourteen complete test methods required")
    return tuple(sorted(names))


def run_controls(root, output, driver_before):
    stage, work = output / "HeptaKernel", output / "controls"
    work.mkdir(mode=0o700)
    (output / "temporary").mkdir(mode=0o700)
    before, buffers = read_inputs(root)
    staged_before = copy_stage(root, stage, before, buffers)
    names = exact_tests(buffers[TEST_PATH])
    emit_json(output / "inputs-before.json", before)
    emit_json(output / "stage-before.json", staged_before)
    os.environ["HEPTA_KTIME_SCALAR_EVIDENCE"] = str(work)
    os.environ["TMPDIR"] = str(output / "temporary")
    # Only the bounded stage is searched for project modules. The original
    # 14-method test file, author, HIA and integer models are unchanged.
    sys.path[:0] = [str(stage / "tests"), str(stage / "tools")]
    declared = set(SOURCE_PINS)
    phase = "setup"
    events, refused, forbidden, project_reads = [], [], [], set()
    stdlib_roots = tuple(sorted({Path(sysconfig.get_path(key)).resolve()
                                for key in ("stdlib", "platstdlib")}))
    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    active = True

    def refuse(event, arguments, reason):
        refused.append({"event": event, "phase": phase, "arguments": repr(arguments), "reason": reason})
        raise RuntimeError("source-entry refusal: " + reason)

    def classify(raw):
        if not isinstance(raw, (str, bytes, os.PathLike)):
            raise RuntimeError("unobserved file descriptor is not an admitted path")
        absolute = Path(os.path.abspath(os.fsdecode(raw)))
        resolved = absolute.resolve(strict=False)
        if absolute != resolved:
            raise RuntimeError("symlink/path alias refused")
        return resolved

    def audit(event, arguments):
        if not active:
            return
        denied = (event in FORBIDDEN or event.startswith("socket.")
                  or event.startswith("ctypes.") or event.startswith("os.exec")
                  or event.startswith("os.spawn")
                  or (event == "import" and arguments
                      and str(arguments[0]).split(".")[0] in {"ctypes", "subprocess", "socket"}))
        if denied:
            forbidden.append({"event": event, "phase": phase, "arguments": repr(arguments)})
            raise RuntimeError("source-only entry forbids " + event)
        if event == "open":
            raw, mode, flags = arguments
            try:
                path = classify(raw)
            except BaseException as error:
                refuse(event, arguments, str(error))
            writing = ((isinstance(mode, str) and any(character in mode for character in "wax+"))
                       or (isinstance(flags, int) and bool(flags & write_flags)))
            if writing:
                if not under(path, output) or under(path, stage):
                    refuse(event, arguments, "write outside evidence or into immutable stage")
            elif under(path, stage):
                name = path.relative_to(stage).as_posix()
                if name not in declared:
                    refuse(event, arguments, "undeclared staged project read")
                if phase == "tests":
                    project_reads.add(name)
            elif under(path, root):
                name = path.relative_to(root).as_posix()
                if name not in declared and path != Path(__file__).resolve():
                    refuse(event, arguments, "undeclared original checkout read")
            elif not (under(path, output) or any(under(path, base) for base in stdlib_roots)):
                refuse(event, arguments, "read outside exact source, evidence and standard library")
            events.append({"event": event, "phase": phase, "path": str(path),
                           "mode": mode, "flags": flags, "write": bool(writing)})
        elif event in ("os.mkdir", "os.remove", "os.rmdir", "os.chmod", "os.utime",
                       "os.rename", "os.replace", "os.link", "os.symlink"):
            if event in ("os.link", "os.symlink"):
                refuse(event, arguments, "links are forbidden")
            raw_paths = arguments[:2] if event in ("os.rename", "os.replace") else arguments[:1]
            for raw in raw_paths:
                try:
                    path = classify(raw)
                except BaseException as error:
                    refuse(event, arguments, str(error))
                if not under(path, output) or under(path, stage):
                    refuse(event, arguments, "mutation outside evidence or into immutable stage")
            events.append({"event": event, "phase": phase, "arguments": repr(arguments)})

    sys.addaudithook(audit)
    report = {
        "schema": SCHEMA, "status": "FAIL", "root": str(root), "stage": str(stage),
        "output": str(output), "published_commit": SOURCE_COMMIT,
        "original_inputs": before, "stage_inputs_before": staged_before,
        "source_input_count": 22, "driver_before": driver_before,
        "test_names": names, "expected_tests": EXPECTED_TESTS,
        "scope": "Twenty-two pinned project files staged before imports; exact original source/model tests, not machine execution",
    }
    result, namespace, error = None, {}, None
    try:
        phase = "tests"
        with (work / "tests.stdout").open("w") as stdout, (work / "tests.stderr").open("w") as stderr:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                namespace = runpy.run_path(str(stage / TEST_PATH), run_name="ktime_scalar_source_entry")
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(namespace["KtimeScalarsTests"])
                if suite.countTestCases() != EXPECTED_TESTS:
                    raise RuntimeError("original test count changed")
                result = unittest.TextTestRunner(stream=stderr, verbosity=2).run(suite)
        if result.testsRun != EXPECTED_TESTS or not result.wasSuccessful() or result.skipped:
            raise RuntimeError("original source/model suite failed or skipped")
    except BaseException:
        error = traceback.format_exc()

    try:
        phase = "readback"
        report.update(tests_run=0 if result is None else result.testsRun,
                      failures=[] if result is None else [{"test": str(test), "trace": detail}
                                                        for test, detail in result.failures],
                      errors=[] if result is None else [{"test": str(test), "trace": detail}
                                                      for test, detail in result.errors],
                      skipped=[] if result is None else [{"test": str(test), "reason": reason}
                                                       for test, reason in result.skipped])
        if error is not None:
            report["exception"] = error
        evidence = namespace.get("EVIDENCE", {})
        vectors = evidence.get("vectors", [])
        vector_path = work / "oracle-vectors.jsonl"
        with vector_path.open("xb") as stream:
            for vector in vectors:
                stream.write((json.dumps(vector, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        report["vectors"] = {"actual_rows": len(vectors), **identity(vector_path)}
        report["model_evidence"] = emit_json(work / "model-evidence.json",
                                           {key: value for key, value in evidence.items() if key != "vectors"})
        text_module = sys.modules.get("linux_ktime_scalars_v1_text")
        report["text_interpreter_actual"] = {} if text_module is None else dict(text_module.COUNTERS)
        after, _ = read_inputs(root)
        staged_after, _ = read_inputs(stage)
        inventory(stage)
        report["original_inputs_after"], report["stage_inputs_after"] = after, staged_after
        report["all_original_bytes_modes_unchanged"] = before == after
        report["all_staged_bytes_modes_unchanged"] = staged_before == staged_after
        report["driver_after"] = identity(Path(__file__).resolve())
        report["driver_unchanged"] = report["driver_after"] == driver_before
        modules = {}
        for name, module in sorted(tuple(sys.modules.items())):
            raw_path = getattr(module, "__file__", None)
            if raw_path:
                path = Path(raw_path)
                if path.is_file() and not path.is_symlink():
                    path = path.resolve(strict=True)
                    if under(path, stage) or any(under(path, base) for base in stdlib_roots):
                        modules[name] = identity(path)
        report["loaded_modules"] = modules
        report["loaded_project_modules"] = {name: row for name, row in modules.items()
                                            if under(Path(row["path"]), stage)}
        report["actual_project_reads"] = sorted(project_reads)
        report["actual_project_read_count"] = len(project_reads)
        report["project_read_set_equal"] = project_reads == declared
        report["inner_streams"] = {name: identity(work / name)
                                   for name in ("tests.stdout", "tests.stderr")}
        report["forbidden_events"], report["refused_paths"] = list(forbidden), list(refused)
        report["path_events"] = list(events)
        report["new_hia_compilers"] = report["new_decoders"] = report["new_gates"] = 0
        report["subject_loads"] = report["native_calls"] = report["guest_executions"] = 0
        report["status"] = "PASS" if (
            error is None and result is not None and result.wasSuccessful()
            and not result.skipped and result.testsRun == EXPECTED_TESTS
            and len(vectors) == EXPECTED_VECTORS and project_reads == declared
            and before == after and staged_before == staged_after and report["driver_unchanged"]
            and not forbidden and not refused
        ) else "FAIL"
    except BaseException:
        report["readback_exception"] = traceback.format_exc()
        report["status"] = "FAIL"
    finally:
        active = False
    emit_json(output / "report.json", report)
    for name, target in (("tests.stdout", sys.stdout), ("tests.stderr", sys.stderr)):
        path = work / name
        if path.is_file():
            target.write(path.read_text())
            target.flush()
    print(json.dumps({"status": report["status"], "tests_run": report.get("tests_run", 0),
                      "source_inputs": len(SOURCE_PINS),
                      "vectors": report.get("vectors", {}).get("actual_rows", 0),
                      "actual_project_reads": report.get("actual_project_read_count", 0)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise SystemExit("Use a fresh python -I -S -B process")
    if sys.flags.optimize or not __debug__:
        raise SystemExit("Assertions are required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, output = require_root_output(args.root, args.output)
    os.umask(0o077)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    # -B forbids bytecode writes but still permits importlib cache probes.
    # Redirect those probes into this fresh private output before project imports;
    # staged undeclared reads retain their original unconditional refusal.
    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    driver_before = identity(Path(__file__).resolve())
    emit_json(output / "invocation.json", {
        "executable": sys.executable, "argv": sys.argv, "cwd": str(Path.cwd()),
        "root": str(root), "output": str(output), "driver": driver_before,
        "bytecode_cache": {"previous_prefix": previous_pycache_prefix,
                           "active_prefix": sys.pycache_prefix,
                           "dont_write_bytecode": sys.dont_write_bytecode,
                           "stage_undeclared_reads_still_refused": True},
        "isolation": {"isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
                      "dont_write_bytecode": sys.flags.dont_write_bytecode, "optimize": sys.flags.optimize},
    })
    try:
        return run_controls(root, output, driver_before)
    except BaseException:
        emit_json(output / "entry-failure.json", {"status": "FAIL", "exception": traceback.format_exc()})
        raise


if __name__ == "__main__":
    raise SystemExit(main())
