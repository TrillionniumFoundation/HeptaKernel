#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Double-compile one pair-bitmap source and run the fixed four-export guarded C reference fixture."""
from pathlib import Path
import argparse, hashlib, json, os, platform, re, resource, signal, stat, sys, traceback, types

CONFIGURATION = {"bytes":13310,"sha256":"2733166045681dc253601697dfaf9e2f4ac31a07ac11f81ad84ae30bd518004e","git_blob":"70f0df934ea3de45c89d3981b75884e18add4db0"}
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

def typed_graph(h,raws,graph,elf):
    h.need(list(raws) == ["pair"], "one exact pair object")
    raw = raws["pair"]
    record = graph["object_record"](raw, elf, "pair", "newly double-compiled by original58c", "pair.o")
    names = ["__bitmap_weight_and", "__bitmap_weight_andnot", "bitmap_weight_and", "bitmap_weight_andnot"]
    h.need(set(record["exports"]) == set(names) and not record["metadata"]["imports"]
           and not record["metadata"]["relocations"], "four exports without imports or external CALLs")
    for index, name in enumerate(names):
        exported = record["metadata"]["exports"][name]
        h.need(exported["parameters"] == [6, 6, 3] and
               exported["result"] == (3 if index < 2 else 1) and
               exported["effects"] == 10 and exported["contract"] == 1 and exported["calls"] == 0,
               "exact pair generic/public borrowed signature")
    return {"status": "PASS", "objects": [record], "bindings": [], "exports": 4, "imports": 0,
            "actual_external_CALL_relocations": 0, "native_prelink_executions": 0,
            "scope": "Exact specialized original metadata reader for four readonly pair exports; no external import edges. Complete physical text/metadata embedding checked separately."}

def metadata_controls(h, objects, graph, baseline, elf):
    """Ordinary byte-only mutations; no changed object is linked or executed."""
    h.need(list(objects) == ["pair"], "one exact actual pair object")
    raw = objects["pair"]
    accepted = graph["object_record"](raw, elf, "pair", "actual original58c bytes", "pair.o")
    h.need(accepted["metadata"]["section"] == ".hia.abi", "exact pair metadata section")
    results = []
    try:
        baseline["object_record"](raw, elf, "pair", "u32 rejection control", "pair.o")
    except ValueError as error:
        h.need(str(error) == "record type/effect", "original reader rejects the u32 tuple")
        results.append({"case": "original-reader-u32", "status": "REJECTED",
                        "object": h.identity(raw), "error": str(error), "mutated": False})
    else:
        raise ValueError("original restricted reader unexpectedly accepted u32")
    section = elf(raw)["sections"][".hia.abi"]
    h.need(int.from_bytes(section["data"][16:24], "little") == 4, "all four actual metadata records")
    for index in range(4):
        record = section["offset"] + 32 + index * 320
        h.need(int.from_bytes(raw[record:record + 8], "little") == 2, "actual export kind")
        original_result = int.from_bytes(raw[record + 24:record + 32], "little")
        h.need(original_result == (3 if index < 2 else 1), "actual generic/public return width")
        mutations = [
            ("arity-two", 16, 2, "record type/effect"),
            ("arity-four", 16, 4, "record type/effect"),
            ("mutable-left", 40, 7, "record type/effect"),
            ("mutable-right", 48, 7, "record type/effect"),
            ("u64-count", 56, 1, "record type/effect"),
            ("buffer-count", 56, 6, "record type/effect"),
            ("wrong-generic-public-result", 24, 1 if index < 2 else 3, "record type/effect"),
            ("write-effect", 32, 14, "record type/effect"),
            ("wrong-contract", 312, 0, "record header"),
            ("unused-parameter", 64, 1, "record type/effect"),
            ("import-kind", 0, 1, "record type/effect"),
            ("wrong-CALL-count", 304, 1, "export extent"),
            ("wrong-symbol-index", 296, 2 + ((index + 1) % 4), "symbol binding"),
            ("unsupported-export-spelling", 168, int.from_bytes(b"BAD_NAME", "little"), "record type/effect")]
        for name, offset, value, message in mutations:
            at = record + offset
            original = int.from_bytes(raw[at:at + 8], "little")
            h.need(original != value, "single-field negative control actually changes bytes")
            changed = raw[:at] + value.to_bytes(8, "little") + raw[at + 8:]
            try:
                graph["object_record"](changed, elf, "pair", "byte-only negative control", "pair.o")
            except ValueError as error:
                h.need(str(error) == message, "exact metadata rejection: " + name)
                results.append({"case": "pair-record-" + str(index) + "-" + name,
                                "status": "REJECTED", "object": h.identity(raw),
                                "changed": h.identity(changed), "absolute_offset": at,
                                "original_u64": original, "replacement_u64": value,
                                "error": str(error), "mutated": True})
            else:
                raise ValueError("invalid pair metadata accepted: " + name)
    h.need(len(results) == 57 and sum(row["mutated"] for row in results) == 56,
           "complete pair metadata rejection controls")
    return {"status": "PASS", "positive_objects": 1, "rejections": results, "rejected": 57,
            "actual_original_objects": {"pair": h.identity(raw)}, "modified_objects_linked_or_executed": 0,
            "scope": "One untouched pair object accepted; original reader rejects u32. Fourteen independent field changes for each of four exports preserve each attempted mutation and exact rejection message."}

def observe(h, options, repository, config, config_path, config_raw, helper_raw):
    h.INPUTS = {}
    h.TOOLS = []
    h.EXPANDED_TAR_CHARGE = 0
    h.QUIESCENT = True
    h.OWN_ROOT = False
    h.REPORT = {
        "schema": "heptakernel.linux-bitmap-weight-pair-native-observation.v1",
        "status": "STARTED", "commands": [], "native": [],
        "actual_HIA_compiler_calls": 0, "actual_GCC_builds": 0,
        "actual_native_runs": 0, "completed_native_entries": 0,
        "actual_native_entries": 0, "actual_native_returned_entries": 0,
        "actual_native_trap_entries": 0, "original_bootstrap_replayed": False,
        "automatic_retry": False, "kernel_or_guest_activation": False,
        "full_linux_complete": False, "system_library_complete_custody": False,
        "configuration": h.identity(config_raw),
        "source_checkpoint": config["source_checkpoint"],
        "helper_entry_points_not_called": ["main", "session", "archive_results", "typed_graph"]}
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
    graph_relation = json.loads(files["graph_relation"])
    graph_patch = graph_relation["patches"]
    h.need(len(graph_patch) == 1, "one exact metadata reader predicate")
    graph_before, graph_after = graph_patch[0]["before"], graph_patch[0]["after"]
    graph_text = files["graph"].decode()
    h.need(graph_text.count(graph_after) == 1 and
           graph_text.replace(graph_after, graph_before).encode() == files["graph_baseline"],
           "complete exact original graph inverse")
    graph = h.load_selected(files["graph"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"}, "pair-graph")
    baseline_graph = h.load_selected(files["graph_baseline"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"}, "original-restricted-graph")
    elf = h.load_selected(files["elf"], {"sha", "elf"}, set(), "elf")["elf"]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
    (h.ROOT / "native/tmp").mkdir(parents=True)
    oracle = types.ModuleType("bitmap_weight_pair_fixed_data_oracle")
    oracle.__file__ = str(h.ROOT / "source/review_fixture.py")
    exec(compile(files["oracle"], oracle.__file__, "exec"), oracle.__dict__)
    fixture_report, expected_stdout = oracle.review_fixture(files["fixture"], json.loads(files["cases"]))
    h.need(fixture_report["status"] == "FIXED_DATA_ORACLE_PASS" and
           fixture_report["records"] == 1680 and fixture_report["successful_return_entries"] == 20176
           and fixture_report["expected_trap_entries"] == 32
           and fixture_report["total_export_entry_attempts"] == 20208
           and expected_stdout == files["expected_stdout"], "independent complete fixed-data oracle")
    h.REPORT["fixture_data_review"] = fixture_report
    h.save("fixture-data-review.json", h.serial(fixture_report))
    h.REPORT["expected_native_stdout"] = h.identity(expected_stdout)
    gcc = tools["gcc"]["path"]
    version = h.invoke("gcc-version", [gcc, "-dumpfullversion"], 10, h.MIB)
    h.need(re.fullmatch(rb"14(?:\.[0-9]+){1,2}\n", version) is not None, "GCC major version 14")
    h.REPORT["GCC_version"] = version.decode().strip()
    h.REPORT["source_signatures"] = {}
    h.REPORT["canonical_objects"] = {}
    h.REPORT["objects"] = {}
    objects = {}
    object_paths = {}
    whole_metadata = bytearray()
    for label in ("pair",):
        abi = json.loads(files[label + "_abi"])
        metadata, configuration, counts = h.authored(abi)
        compatible = {"source_sha256": h.identity(files[label])["sha256"],
            "metadata": metadata, "source_counts": counts}
        h.REPORT["source_signatures"][label] = frame["source_signatures"](
            files[label], compatible, configuration)
        compiled = []
        for repeat in (1, 2):
            command_label = "pair-" + label + "-compile-" + str(repeat)
            h.save("commands/" + command_label + "-start.json", h.serial({
                "label": command_label, "compiler": config["compiler"], "stdin": h.identity(files[label]),
                "original_helper": config["inputs"]["frame"]["git_blob"],
                "timeout_seconds": 120, "output_file_soft_limit": h.MIB,
                "output_file_hard_limit": h.MAX_FILE}))
            h.budget(3 * h.MIB)
            resource.setrlimit(resource.RLIMIT_FSIZE, (h.MIB, h.MAX_FILE))
            try:
                data = frame["compiler_call"](compiler, files[label], h.ROOT / "compile",
                                              command_label, h.REPORT)
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
                if h.REPORT["commands"] and h.REPORT["commands"][-1].get("label") == command_label:
                    h.save("commands/" + command_label + "-result.json", h.serial(h.REPORT["commands"][-1]))
            compiled.append(data)
            h.budget()
        h.need(compiled[0] == compiled[1], "two whole original compiler outputs equal: " + label)
        object_raw = compiled[0]
        object_paths[label] = h.save("compile/" + label + ".o", object_raw)
        objects[label] = object_raw
        h.REPORT["objects"][label] = h.identity(object_raw)
        h.REPORT["canonical_objects"][label] = frame["canonical_object"](
            object_raw, metadata, configuration)
        wanted = bytes.fromhex(files[label + "_metadata"].decode("ascii"))
        h.need(len(wanted) == 1312
               and elf(object_raw)["sections"][".hia.abi"]["data"] == wanted,
               "independently authored complete metadata: " + label)
        whole_metadata += wanted
    h.REPORT["metadata_negative_controls"] = metadata_controls(h, objects, graph, baseline_graph, elf)
    h.save("metadata-negative-controls.json", h.serial(h.REPORT["metadata_negative_controls"]))
    h.REPORT["typed_link"] = typed_graph(h, objects, graph, elf)
    h.save("typed-link.json", h.serial(h.REPORT["typed_link"]))
    h.save("canonical-objects.json", h.serial(h.REPORT["canonical_objects"]))
    binary = h.ROOT / "native/guarded"
    argv = [gcc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-builtin", "-fno-strict-aliasing", "-fwrapv", "-fno-trapv",
        "-fno-pie", "-no-pie", "-Wl,-z,noexecstack", "-save-temps=obj",
        "-I", str(h.ROOT / "source/reference/include"),
        "-I", str(h.ROOT / "source/reference/linux/include"),
        str(h.ROOT / "source/guarded.c"), str(object_paths["pair"]), "-o", str(binary)]
    h.invoke("gcc-build", argv, 120, 8 * h.MIB)
    binary.chmod(0o500)
    native_raw = h.read(binary)[0]
    h.REPORT["physical_link"] = h.linked_bytes(native_raw, objects, elf)
    h.need(h.REPORT["physical_link"]["whole_metadata"] == h.identity(bytes(whole_metadata))
           and len(whole_metadata) == 1312, "all 1312 linked metadata bytes")
    h.save("physical-link.json", h.serial(h.REPORT["physical_link"]))
    output = h.invoke("native-guarded", [str(binary), str(h.ROOT / "source/fixture.bin")], 60, 2 * h.MIB)
    h.need(output == expected_stdout, "complete exact guarded transcript")
    h.REPORT["native"].append({"status": "PASS", "optimization": "-O2", "cases": 1680,
        "placements": 3, "exports": 4, "rows": 5040, "zero_pointer_combinations": 4,
        "zero_pointer_entries": 16, "successful_return_entries": 20176,
        "expected_SIGILL_entries": 32, "total_export_entry_attempts": 20208,
        "direct_generic_returned_entries": 10088, "public_returned_entries": 10088,
        "direct_generic_trap_entries": 16, "public_trap_entries": 16,
        "additional_internal_generic_returned_entries": 10088,
        "additional_internal_generic_trap_entries": 16,
        "sequential_forked_fault_controls": 32,
        "stdout": h.identity(output), "native_image": h.identity(native_raw)})
    h.REPORT["completed_native_entries"] = 20176
    h.need(h.read(binary)[0] == native_raw, "linked binary unchanged")
    for label, raw in objects.items():
        h.need(h.read(object_paths[label])[0] == raw, "compiled object unchanged")
    for role, row in config["inputs"].items():
        h.need(h.read(h.ROOT / row["saved_path"])[0] == files[role], "saved source unchanged")
    for name, wanted in h.INPUTS.items():
        h.need(h.read(Path(name))[1] == wanted, "whole fixed input/tool reread: " + name)
    h.REPORT.update(status="LINUX_BITMAP_WEIGHT_PAIR_20176_RETURNED_32_TRAPS_PASS",
        actual_native_entries=20208, actual_native_returned_entries=20176,
        actual_native_trap_entries=32, all_inputs_and_measured_tools_reread=True)

def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
            not sys.flags.optimize and __debug__):
        raise SystemExit("Use Python -I -S -B with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--output", required=True)
    options = parser.parse_args()
    repository = Path(__file__).resolve(strict=True).parent.parent
    config_path = repository / "tools/linux_bitmap_weight_pair.json"
    config_raw = bootstrap_read(config_path, CONFIGURATION)
    config = json.loads(config_raw)
    helper_path = repository / config["inputs"]["runner"]["path"]
    helper_raw = bootstrap_read(helper_path, config["inputs"]["runner"])
    h = types.ModuleType("bitmap_weight_pair_frozen_support")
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
        r["label"].startswith("pair-") and "-compile-" in r["label"] for r in commands)
    h.REPORT["actual_GCC_builds"] = sum(r.get("started") is True and
        r["label"] == "gcc-build" for r in commands)
    h.REPORT["actual_native_runs"] = sum(r.get("started") is True and
        r["label"].startswith("native-") for r in commands)
    if h.REPORT["actual_native_runs"] and h.REPORT["status"] != "LINUX_BITMAP_WEIGHT_PAIR_20176_RETURNED_32_TRAPS_PASS":
        h.REPORT["actual_native_entries"] = None
        h.REPORT["actual_native_returned_entries"] = None
        h.REPORT["actual_native_trap_entries"] = None
    h.REPORT["inputs"] = h.INPUTS
    if h.OWN_ROOT:
        try:
            h.REPORT["budget_before_report"] = h.budget()
            h.save("report.json", h.serial(h.REPORT))
            h.budget()
        except BaseException as error:
            print("BITMAP_WEIGHT_PAIR_REPORT_FAILURE " + repr(error), file=sys.stderr)
            status = 1
    print("BITMAP_WEIGHT_PAIR_RESULT " + json.dumps({"status": h.REPORT["status"],
        "output": str(h.ROOT), "actual_HIA_compiler_calls": h.REPORT["actual_HIA_compiler_calls"],
        "actual_native_runs": h.REPORT["actual_native_runs"],
        "actual_native_entries": h.REPORT["actual_native_entries"],
        "actual_native_returned_entries": h.REPORT["actual_native_returned_entries"],
        "actual_native_trap_entries": h.REPORT["actual_native_trap_entries"],
        "automatic_retry": False}, sort_keys=True), flush=True)
    return status

if __name__ == "__main__":
    raise SystemExit(main())
