#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the separate linked PMM checker; optionally run its retained 608-case fixture."""
from pathlib import Path
import argparse, hashlib, json, os, platform, re, resource, shutil, signal, stat
import sys, traceback, types

CONFIGURATION = {"bytes":7789,"sha256":"cd76c3c816aa93533525c8f3651e0dc0d4fe244a8a929732cb06b32c1edf3db4","git_blob":"be60cc7b8bfabb03ec415a1e0fd08906682bacb9"}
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

def build(h, options, repository, config, config_path, config_raw, helper_raw):
    h.need(platform.system() == "Linux" and platform.machine() == "x86_64",
           "Linux x86-64 host")
    output_argument = Path(options.output).absolute()
    h.need(not output_argument.exists() and not output_argument.is_symlink(),
           "fresh output directory; retain previous results")
    h.ROOT = output_argument.resolve(strict=False)
    h.need(not h.ROOT.exists() and not h.ROOT.is_symlink(), "fresh canonical output")
    h.INPUTS = {}
    h.TOOLS = []
    h.EXPANDED_TAR_CHARGE = 0
    h.QUIESCENT = True
    h.OWN_ROOT = False
    h.REPORT = {
        "schema": "heptakernel.pmm-bitmap-find-bit-build-observation.v1",
        "status": "STARTED", "mode": options.mode, "commands": [],
        "actual_HIA_compiler_calls": 0, "actual_GCC_builds": 0,
        "actual_native_runs": 0, "actual_native_entries": 0,
        "actual_baseline_entries": 0, "actual_candidate_entries": 0,
        "original_bootstrap_executions": 0, "automatic_retry": False,
        "kernel_or_allocator_activation": False, "whole_linux_acceptance": "HOLD",
        "system_library_complete_custody": False,
        "configuration": h.identity(config_raw), "qualified_objects": config["qualified_objects"],
        "prior_component_qualification": config["qualification"],
        "helper_entry_points_not_called": ["main", "session", "archive_results"]}
    external = set()
    def admit(path, expected=None, role=None):
        canonical = path.resolve(strict=True)
        h.need(not canonical.is_relative_to(h.ROOT), "external input/output paths disjoint")
        raw = h.take(canonical, expected)
        if str(canonical) not in external:
            external.add(str(canonical))
            h.TOOLS.append({"path": str(canonical), **h.INPUTS[str(canonical)], "role": role})
        return canonical, raw

    own_path, own_raw = admit(Path(__file__), role="coordinator")
    admit(config_path, CONFIGURATION, "configuration")
    files = {}
    for role, row in config["inputs"].items():
        path = repository / row["path"]
        h.need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(repository),
               "repository-local pinned file")
        _, files[role] = admit(path, row, role)
    h.need(files["runner"] == helper_raw, "whole loaded helper source")
    compiler_path, compiler_raw = admit(Path(options.compiler), config["compiler"], "original58c")
    requested_cc = shutil.which(options.cc)
    h.need(requested_cc is not None, "gcc-14 is available")
    gcc_path = Path(requested_cc).resolve(strict=True)
    h.need(gcc_path.parent == Path("/usr/bin") and
           gcc_path.name in ("gcc-14", "x86_64-linux-gnu-gcc-14"),
           "system GCC 14 for x86-64")
    component_roots = [Path("/usr/libexec/gcc/x86_64-linux-gnu/14"),
                       Path("/usr/lib/gcc/x86_64-linux-gnu/14")]
    compiler_components = [p for p in component_roots
                           if (p / "cc1").is_file() and (p / "collect2").is_file()]
    h.need(len(compiler_components) == 1, "one complete GCC 14 component directory")
    requested_make = shutil.which(options.make)
    h.need(requested_make is not None, "actual Make executable")
    makefiles = {}
    for name in options.makefile:
        path = Path(name).resolve(strict=True)
        h.need(path.is_relative_to(repository), "repository-local Make input")
        canonical, _ = admit(path, role="makefile")
        makefiles[str(canonical)] = h.INPUTS[str(canonical)]
    h.need(str((repository / config["inputs"]["make_include"]["path"]).resolve(strict=True)) in makefiles,
           "actual target include appears in MAKEFILE_LIST")
    h.REPORT["makefiles"] = makefiles
    tool_paths = {
        "python": Path(sys.executable), "make": Path(requested_make), "make_shell": Path("/bin/sh"),
        "gcc": gcc_path,
        "cc1": compiler_components[0] / "cc1",
        "collect2": compiler_components[0] / "collect2",
        "assembler": Path("/usr/bin/as"), "linker": Path("/usr/bin/ld")}
    tool_rows = {}
    for role, path in tool_paths.items():
        canonical, _ = admit(path, role="host-" + role)
        tool_rows[role] = {"path": str(canonical), **h.INPUTS[str(canonical)]}
    h.REPORT["environment"] = {
        "python": sys.version, "uid": os.getuid(), "gid": os.getgid(),
        "platform": platform.platform(), "tools": tool_rows,
        "system_library_complete_custody": False,
        "GCC_14_version_check": "separate bounded read-only query",
        "original_43_file_bootstrap_replayed": False}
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
    transform = config["baseline_transform"]
    original = files["original"].decode("ascii")
    h.need(original.count(transform["before"]) == 1, "unique original PMM declaration")
    derived = original.replace(transform["before"], transform["after"], 1).encode("ascii")
    h.need(derived == files["baseline"], "whole baseline derived by the sole original declaration transformation")
    h.REPORT["baseline_declaration_transformation"] = {
        "whole_source_equal": True, "original": h.identity(files["original"]),
        "baseline": h.identity(derived), "transform": transform}
    h.save("environment.json", h.serial(h.REPORT["environment"]))
    frame = h.load_selected(files["frame"],
        {"need", "identity", "write_new", "source_signatures", "canonical_object", "compiler_call"},
        {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"}, "frame")
    graph = h.load_selected(files["graph"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"}, "graph")
    original_elf = h.load_selected(files["elf"], {"sha", "elf"}, set(), "elf")["elf"]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
    (h.ROOT / "native/tmp").mkdir(parents=True)
    version = h.invoke("gcc-version", [str(gcc_path), "-dumpfullversion"], 10, h.MIB)
    h.need(re.fullmatch(rb"14(?:\.[0-9]+){1,2}\n", version) is not None, "actual GCC major version 14")
    h.REPORT["actual_GCC_version"] = version.decode().strip()
    hia = {}
    h.REPORT["signatures"] = {}
    h.REPORT["canonical_objects"] = {}
    for label in ("baseline", "candidate", "packed", "provider"):
        raw = files[label]
        abi_role = "provider_abi" if label == "provider" else "packed_abi" if label == "packed" else "pmm_abi"
        abi = json.loads(files[abi_role])
        metadata, configuration, counts = h.authored(abi, label == "provider", label == "baseline")
        compatible = {"source_sha256": h.identity(raw)["sha256"], "metadata": metadata,
            "source_counts": {"calls": counts["calls"], "functions": counts["functions"]}}
        h.REPORT["signatures"][label] = frame["source_signatures"](raw, compatible, configuration)
        compiled = []
        for repeat in (1, 2):
            command_label = label + "-compile-" + str(repeat)
            h.save("commands/" + command_label + "-start.json", h.serial({
                "label": command_label, "compiler": config["compiler"], "stdin": h.identity(raw),
                "timeout_seconds": 120, "original_helper": config["inputs"]["frame"]["git_blob"],
                "output_file_soft_limit": h.MIB, "output_file_hard_limit": h.MAX_FILE}))
            h.budget(3 * h.MIB)
            resource.setrlimit(resource.RLIMIT_FSIZE, (h.MIB, h.MAX_FILE))
            try:
                data = frame["compiler_call"](compiler, raw, h.ROOT / "compile", command_label, h.REPORT)
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
                if h.REPORT["commands"] and h.REPORT["commands"][-1].get("label") == command_label:
                    h.save("commands/" + command_label + "-result.json", h.serial(h.REPORT["commands"][-1]))
            compiled.append(data)
            h.budget()
        h.need(compiled[0] == compiled[1], "two complete identical original compiler outputs: " + label)
        h.need(h.identity(compiled[0]) == config["qualified_objects"][label],
               "newly compiled object equals the entire qualified object: " + label)
        hia[label] = compiled[0]
        h.save("compile/" + label + ".o", compiled[0])
        h.REPORT["canonical_objects"][label] = frame["canonical_object"](hia[label], metadata, configuration)
    h.REPORT["typed_link"] = h.typed_graph(hia, graph, original_elf)
    h.save("typed-link.json", h.serial(h.REPORT["typed_link"]))
    binary = h.ROOT / "native/boundary"
    argv = [str(gcc_path), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-builtin", "-fno-strict-aliasing", "-fwrapv", "-fno-trapv", "-fno-pie", "-no-pie",
        "-Wl,-z,noexecstack", "-save-temps=obj", str(h.ROOT / "source/harness.c"),
        *[str(h.ROOT / ("compile/" + name + ".o")) for name in hia],
        "-o", str(binary)]
    h.invoke("gcc-build-and-link", argv, 120, 8 * h.MIB)
    binary.chmod(0o500)
    native_raw = h.read(binary)[0]
    h.REPORT["physical_link"] = h.linked_bytes(native_raw, hia, original_elf)
    h.save("physical-link.json", h.serial(h.REPORT["physical_link"]))
    if options.mode == "test":
        output = h.invoke("native-boundary", [str(binary), str(h.ROOT / "source/boundary-fixture.bin")],
                          60, 2 * h.MIB)
        boundary = json.loads(files["fixture_plan"])
        h.need(boundary["cases"] == 608 and len(boundary["rows"]) == 608 and
               boundary["planned_entries"] == {"baseline": 1824, "candidate": 1824, "total": 3648},
               "frozen complete 608-case fixture")
        expected = []
        for index, row in enumerate(boundary["rows"]):
            h.need(row["id"] == index and type(row["expected"]) is int and 0 <= row["expected"] <= 5,
                   "ordered fixed u32 statuses")
            for placement in range(3):
                expected.append("PBFI," + str(index) + "," + str(placement) + "," +
                                ",".join([str(row["expected"])] * 3))
        expected.append("DONE,608,3,1824,1824,3648")
        h.need(output == ("\n".join(expected) + "\n").encode(), "complete exact native transcript")
        h.REPORT.update(actual_native_entries=3648, actual_baseline_entries=1824, actual_candidate_entries=1824)
        h.REPORT["native"] = {"status": "PASS", "runs": 1, "literal_cases": 608, "placements": 3,
            "complete_rows": 1824, "baseline_entries": 1824, "candidate_entries": 1824,
            "total_entries": 3648, "stdout": h.identity(output), "fixture": h.identity(files["fixture"])}
    h.need(h.read(binary)[0] == native_raw, "linked binary unchanged")
    for name, raw in hia.items():
        h.need(h.read(h.ROOT / ("compile/" + name + ".o"))[0] == raw, "all four new HIA objects unchanged")
    for role, row in config["inputs"].items():
        h.need(h.read(h.ROOT / row["saved_path"])[0] == files[role], "saved fixed source unchanged")
    for name, wanted in h.INPUTS.items():
        h.need(h.read(Path(name))[1] == wanted, "complete fixed input/tool reread: " + name)
    h.REPORT["all_repository_inputs_and_actual_host_tools_reread"] = True
    h.REPORT["status"] = "PMM_FIND_BIT_NATIVE_3648_PASS" if options.mode == "test" else "PMM_FIND_BIT_BUILD_PASS"

def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
            not sys.flags.optimize and __debug__):
        raise SystemExit("Use Python -I -S -B with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--cc", default="gcc-14")
    parser.add_argument("--make", default="make")
    parser.add_argument("--makefile", action="append", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--mode", required=True, choices=("build", "test"))
    options = parser.parse_args()
    repository = Path(__file__).resolve(strict=True).parent.parent
    config_path = repository / "tools/pmm_bitmap_find_bit.json"
    config_raw = bootstrap_read(config_path, CONFIGURATION)
    config = json.loads(config_raw)
    runner = config["inputs"]["runner"]
    helper_path = repository / runner["path"]
    helper_raw = bootstrap_read(helper_path, runner)
    h = types.ModuleType("pmm_bitmap_find_bit_frozen_helper")
    h.__file__ = str(helper_path)
    exec(compile(helper_raw, str(helper_path), "exec"), h.__dict__)
    signal.signal(signal.SIGALRM, h.alarm_handler)
    signal.alarm(600)
    status = 1
    try:
        build(h, options, repository, config, config_path, config_raw, helper_raw)
        status = 0
    except BaseException as error:
        h.REPORT.update(status="FAIL", error={"type": type(error).__name__, "message": str(error),
                                             "traceback": traceback.format_exc()})
    finally:
        signal.alarm(0)
    commands = h.REPORT["commands"]
    h.REPORT["actual_HIA_compiler_calls"] = sum(row.get("started") is True and "-compile-" in row["label"]
                                               for row in commands)
    h.REPORT["actual_GCC_builds"] = sum(row.get("started") is True and row["label"] == "gcc-build-and-link"
                                     for row in commands)
    h.REPORT["actual_native_runs"] = sum(row.get("started") is True and row["label"] == "native-boundary"
                                      for row in commands)
    if h.REPORT["actual_native_runs"] and h.REPORT["actual_native_entries"] != 3648:
        h.REPORT.update(actual_native_entries=None, actual_baseline_entries=None, actual_candidate_entries=None)
    h.REPORT["inputs"] = h.INPUTS
    if h.OWN_ROOT:
        try:
            h.REPORT["budget_before_report"] = h.budget()
            h.save("report.json", h.serial(h.REPORT))
            h.budget()
        except BaseException as error:
            print("PMM_FIND_BIT_REPORT_FAILURE " + repr(error), file=sys.stderr)
            status = 1
    print("PMM_FIND_BIT_RESULT " + json.dumps({"status": h.REPORT["status"],
        "output": str(h.ROOT), "actual_HIA_compiler_calls": h.REPORT["actual_HIA_compiler_calls"],
        "actual_native_runs": h.REPORT["actual_native_runs"],
        "actual_native_entries": h.REPORT["actual_native_entries"],
        "original_local_files_deleted": False, "automatic_retry": False}, sort_keys=True), flush=True)
    return status

if __name__ == "__main__":
    raise SystemExit(main())
