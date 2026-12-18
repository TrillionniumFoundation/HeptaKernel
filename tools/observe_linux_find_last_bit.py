#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the last-set-bit HIA source twice and run its finite guarded O0/O2 fixture."""
from pathlib import Path
import argparse, hashlib, json, os, platform, re, resource, signal, stat, sys, traceback, types

CONFIGURATION = {"bytes":5707,"sha256":"c8bca096d36e995243e0778f6784b0c2d627b782b601b4eec4afb3d7d4064684","git_blob":"e605e9c2687901180c7d3e53d19754529815922a"}
MAX_FILE = 64 * 1024 * 1024

def bootstrap_read(path, expected):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or before.st_nlink != 1:
        raise ValueError("ordinary fixed source: " + str(path))
    if before.st_size > MAX_FILE:
        raise ValueError("64 MiB fixed-source bound")
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE + 1)
    after = path.lstat()
    identity = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if (len(raw) != after.st_size or len(raw) > MAX_FILE or
        (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
        (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or
        identity != {key: expected[key] for key in identity}):
        raise ValueError("whole stable fixed source: " + str(path))
    return raw

def observe(h, options, repository, config, config_path, config_raw, helper_raw):
    h.INPUTS = {}
    h.TOOLS = []
    h.EXPANDED_TAR_CHARGE = 0
    h.QUIESCENT = True
    h.OWN_ROOT = False
    h.REPORT = {
        "schema": "heptakernel.linux-find-last-bit-native-observation.v1",
        "status": "STARTED", "commands": [], "native": [],
        "actual_HIA_compiler_calls": 0, "actual_GCC_builds": 0,
        "actual_native_runs": 0, "completed_native_entries": 0,
        "actual_native_entries": 0, "original_bootstrap_replayed": False,
        "automatic_retry": False, "kernel_or_guest_activation": False,
        "full_linux_complete": False, "system_library_complete_custody": False,
        "configuration": h.identity(config_raw),
        "source_checkpoint": config["source_checkpoint"],
        "helper_entry_points_not_called": ["main", "session", "archive_results"]}
    h.need(platform.system() == "Linux" and platform.machine() == "x86_64",
           "Linux x86-64 host")
    requested = Path(options.output).absolute()
    h.need(not requested.exists() and not requested.is_symlink(), "fresh output")
    h.ROOT = requested.resolve(strict=False)
    h.need(not h.ROOT.exists() and not h.ROOT.is_symlink(), "fresh canonical output")
    external = set()
    def admit(path, expected=None, role=None):
        canonical = path.resolve(strict=True)
        h.need(not canonical.is_relative_to(h.ROOT), "external inputs disjoint from output")
        raw = h.take(canonical, expected)
        if str(canonical) not in external:
            external.add(str(canonical))
            h.TOOLS.append({"path": str(canonical), **h.INPUTS[str(canonical)], "role": role})
        return canonical, raw

    _, own_raw = admit(Path(__file__), role="coordinator")
    admit(config_path, CONFIGURATION, "configuration")
    files = {}
    for role, row in config["inputs"].items():
        path = repository / row["path"]
        h.need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(repository),
               "repository-local input")
        _, files[role] = admit(path, row, role)
    h.need(files["runner"] == helper_raw, "whole loaded helper identity")
    _, compiler_raw = admit(Path(options.compiler), config["compiler"], "original58c")
    tools = {}
    for role, row in config["measured_tools"].items():
        path, _ = admit(Path(row["path"]), row, "host-" + role)
        tools[role] = {"path": str(path), **h.INPUTS[str(path)]}
    h.need(Path(sys.executable).resolve(strict=True) == Path(tools["python"]["path"]),
           "measured actual Python executable")
    h.REPORT["environment"] = {
        "python": sys.version, "uid": os.getuid(), "gid": os.getgid(),
        "platform": platform.platform(), "tools": tools,
        "system_library_complete_custody": False}
    h.budget(h.MIB)
    os.umask(0o077)
    h.ROOT.parent.mkdir(parents=True, exist_ok=True)
    h.ROOT.mkdir(mode=0o700)
    h.OWN_ROOT = True
    h.save("control/coordinator.py", own_raw)
    h.save("control/configuration.json", config_raw)
    for role, row in config["inputs"].items():
        h.save(row["saved_path"], files[role])
    compiler = h.save("compile/original-compiler", compiler_raw, 0o500)
    h.take(compiler, config["compiler"])
    h.save("environment.json", h.serial(h.REPORT["environment"]))
    frame = h.load_selected(files["frame"],
        {"need", "identity", "write_new", "source_signatures", "canonical_object", "compiler_call"},
        {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"}, "frame")
    elf = h.load_selected(files["elf"], {"sha", "elf"}, set(), "elf")["elf"]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
    (h.ROOT / "native/tmp").mkdir(parents=True)
    gcc = tools["gcc"]["path"]
    version = h.invoke("gcc-version", [gcc, "-dumpfullversion"], 10, h.MIB)
    h.need(re.fullmatch(rb"14(?:\.[0-9]+){1,2}\n", version) is not None, "GCC major version 14")
    h.REPORT["GCC_version"] = version.decode().strip()
    abi = json.loads(files["abi"])
    metadata, configuration, counts = h.authored(
        {"exports": abi["exports"], "source_counts": {"functions": 4, "calls": 3}}, provider=True)
    compatible = {"source_sha256": h.identity(files["source"])["sha256"],
        "metadata": metadata, "source_counts": counts}
    h.REPORT["source_signatures"] = frame["source_signatures"](
        files["source"], compatible, configuration)
    compiled = []
    for repeat in (1, 2):
        label = "last-bit-compile-" + str(repeat)
        h.save("commands/" + label + "-start.json", h.serial({
            "label": label, "compiler": config["compiler"], "stdin": h.identity(files["source"]),
            "original_helper": config["inputs"]["frame"]["git_blob"],
            "timeout_seconds": 120, "output_file_soft_limit": h.MIB,
            "output_file_hard_limit": h.MAX_FILE}))
        h.budget(3 * h.MIB)
        resource.setrlimit(resource.RLIMIT_FSIZE, (h.MIB, h.MAX_FILE))
        try:
            data = frame["compiler_call"](compiler, files["source"], h.ROOT / "compile",
                                          label, h.REPORT)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
            if h.REPORT["commands"] and h.REPORT["commands"][-1].get("label") == label:
                h.save("commands/" + label + "-result.json", h.serial(h.REPORT["commands"][-1]))
        compiled.append(data)
        h.budget()
    h.need(compiled[0] == compiled[1], "two whole original compiler outputs equal")
    object_raw = compiled[0]
    object_path = h.save("compile/last-bit.o", object_raw)
    h.REPORT["object"] = h.identity(object_raw)
    h.REPORT["canonical_object"] = frame["canonical_object"](object_raw, metadata, configuration)
    obj = elf(object_raw)
    wanted_metadata = bytes.fromhex(files["metadata"].decode("ascii"))
    h.need(len(wanted_metadata) == 672 and
           obj["sections"][".hia.abi"]["data"] == wanted_metadata,
           "independently authored complete two-export metadata")
    h.need(obj["sections"][".rela.text"]["data"] == b"", "no external CALL relocations")
    h.need(not any(r["name"] and r["section"] == 0 for r in obj["records"]),
           "no undefined object symbols")
    h.save("canonical-object.json", h.serial(h.REPORT["canonical_object"]))

    cases = json.loads(files["cases"])
    h.need(len(cases["rows"]) == 153 and cases["placements"] == 3 and
           cases["exports"] == ["_find_last_bit", "find_last_bit"] and
           cases["zero_pointer_controls"] == 2 and
           cases["planned_entries_per_optimization"] == 922 and
           cases["planned_optimizations"] == ["-O0", "-O2"], "frozen fixture shape")
    expected = ["FIND_LAST_BIT_GUARDED_V1"]
    for index, row in enumerate(cases["rows"]):
        n, want = int(row["size"]), int(row["expected"])
        words = [int(v) for v in row["words"]]
        h.need(row["row"] == index and 0 <= n <= 257 and len(words) == 5 and
               all(0 <= v < 1 << 64 for v in words) and 0 <= want <= n,
               "literal row shape")
        seen = n
        for position in range(n):
            if (words[position // 64] >> (position % 64)) & 1:
                seen = position
        h.need(seen == want, "independent ascending-bit literal oracle")
        extent = 8 * (n // 64 + (n % 64 != 0))
        for placement in range(3):
            for function in range(2):
                expected.append(",".join(map(str, ("ROW", index, placement, function,
                                                   n, extent, want, want))))
    for pointer in range(2):
        for function in range(2):
            expected.append("ZERO," + str(pointer) + "," + str(function) + ",0")
    expected.append("DONE,153,3,2,4,922")
    expected_stdout = ("\n".join(expected) + "\n").encode("ascii")
    h.REPORT["expected_native_stdout"] = h.identity(expected_stdout)
    h.save("source/expected-native-stdout.txt", expected_stdout)
    h.REPORT["physical_links"] = {}
    binaries = {}
    for optimization in ("O0", "O2"):
        binary = h.ROOT / ("native/guarded-" + optimization)
        argv = [gcc, "-std=gnu11", "-" + optimization, "-Wall", "-Wextra", "-Werror",
            "-fno-builtin", "-fno-strict-aliasing", "-fwrapv", "-fno-trapv",
            "-fno-pie", "-no-pie", "-Wl,-z,noexecstack", "-save-temps=obj",
            str(h.ROOT / "source/guarded.c"), str(object_path), "-o", str(binary)]
        h.invoke("gcc-build-" + optimization, argv, 120, 8 * h.MIB)
        binary.chmod(0o500)
        native_raw = h.read(binary)[0]
        binaries[str(binary)] = native_raw
        link = h.linked_bytes(native_raw, {"last_bit": object_raw}, elf)
        h.need(link["whole_metadata"] == h.identity(wanted_metadata), "672 linked metadata bytes")
        h.REPORT["physical_links"][optimization] = link
        h.save("physical-link-" + optimization + ".json", h.serial(link))
        output = h.invoke("native-" + optimization, [str(binary)], 60, 2 * h.MIB)
        h.need(output == expected_stdout, "complete exact guarded transcript " + optimization)
        h.REPORT["native"].append({"status": "PASS", "optimization": optimization,
            "cases": 153, "placements": 3, "exports": 2, "rows": 918,
            "zero_pointer_entries": 4, "native_entries": 922, "stdout": h.identity(output),
            "native_image": h.identity(native_raw)})
        h.REPORT["completed_native_entries"] += 922
    for name, raw in binaries.items():
        h.need(h.read(Path(name))[0] == raw, "linked binary unchanged")
    h.need(h.read(object_path)[0] == object_raw, "compiled object unchanged")
    for role, row in config["inputs"].items():
        h.need(h.read(h.ROOT / row["saved_path"])[0] == files[role], "saved source unchanged")
    for name, wanted in h.INPUTS.items():
        h.need(h.read(Path(name))[1] == wanted, "whole fixed input/tool reread: " + name)
    h.REPORT.update(status="LINUX_FIND_LAST_BIT_GUARDED_1844_PASS",
        actual_native_entries=1844, all_inputs_and_measured_tools_reread=True)

def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
            not sys.flags.optimize and __debug__):
        raise SystemExit("Use Python -I -S -B with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--output", required=True)
    options = parser.parse_args()
    repository = Path(__file__).resolve(strict=True).parent.parent
    config_path = repository / "tools/linux_find_last_bit.json"
    config_raw = bootstrap_read(config_path, CONFIGURATION)
    config = json.loads(config_raw)
    helper_path = repository / config["inputs"]["runner"]["path"]
    helper_raw = bootstrap_read(helper_path, config["inputs"]["runner"])
    h = types.ModuleType("last_bit_frozen_support")
    h.__file__ = str(helper_path)
    exec(compile(helper_raw, str(helper_path), "exec"), h.__dict__)
    signal.signal(signal.SIGALRM, h.alarm_handler)
    signal.alarm(600)
    status = 1
    try:
        observe(h, options, repository, config, config_path, config_raw, helper_raw)
        status = 0
    except BaseException as error:
        h.REPORT.update(status="FAIL", error={"type": type(error).__name__,
            "message": str(error), "traceback": traceback.format_exc()})
    finally:
        signal.alarm(0)
    commands = h.REPORT["commands"]
    h.REPORT["actual_HIA_compiler_calls"] = sum(r.get("started") is True and
        r["label"].startswith("last-bit-compile-") for r in commands)
    h.REPORT["actual_GCC_builds"] = sum(r.get("started") is True and
        r["label"].startswith("gcc-build-") for r in commands)
    h.REPORT["actual_native_runs"] = sum(r.get("started") is True and
        r["label"].startswith("native-") for r in commands)
    if h.REPORT["actual_native_runs"] and h.REPORT["status"] != "LINUX_FIND_LAST_BIT_GUARDED_1844_PASS":
        h.REPORT["actual_native_entries"] = None
    h.REPORT["inputs"] = h.INPUTS
    if h.OWN_ROOT:
        try:
            h.REPORT["budget_before_report"] = h.budget()
            h.save("report.json", h.serial(h.REPORT))
            h.budget()
        except BaseException as error:
            print("LAST_BIT_REPORT_FAILURE " + repr(error), file=sys.stderr)
            status = 1
    print("LAST_BIT_RESULT " + json.dumps({"status": h.REPORT["status"],
        "output": str(h.ROOT), "actual_HIA_compiler_calls": h.REPORT["actual_HIA_compiler_calls"],
        "actual_native_runs": h.REPORT["actual_native_runs"],
        "actual_native_entries": h.REPORT["actual_native_entries"],
        "automatic_retry": False}, sort_keys=True), flush=True)
    return status

if __name__ == "__main__":
    raise SystemExit(main())
