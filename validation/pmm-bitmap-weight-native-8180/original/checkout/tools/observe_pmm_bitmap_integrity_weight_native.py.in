#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse six original HIA objects for the fixed PMM and exact-capacity packed weight fixture."""
from pathlib import Path
import argparse, hashlib, json, os, platform, re, resource, signal, stat, sys, traceback, types

CONFIGURATION = {"bytes":29210,"sha256":"1711a3115a1e1b27b449eedf8392a27485643ad60dfdf196505c7f3f04e4e0f9","git_blob":"bc4c5fd40bc3f46e30ccb711b67c1d8dbee2381a"}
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

def typed_graph(h, raws, graph, elf, config):
    records = [graph["object_record"](raw, elf, label, "fixed previously compiled original bytes", label + ".o")
               for label, raw in raws.items()]
    definitions = {}
    for row in records:
        for name in row["exports"]:
            h.need(name not in definitions, "duplicate HIA export")
            definitions[name] = row
    bindings = []
    for caller in records:
        for name, declaration in caller["metadata"]["imports"].items():
            h.need(name in definitions, "undefined HIA import")
            provider = definitions[name]
            h.need(name in provider["metadata"]["exports"], "typed HIA provider")
            exported = provider["metadata"]["exports"][name]
            h.need(graph["signature"](declaration) == graph["signature"](exported)
                   and declaration["contract"] == exported["contract"] == 1,
                   "exact typed/effect/contract signature")
            sites = [r for r in caller["metadata"]["relocations"] if r["name"] == name]
            h.need(len(sites) == declaration["calls"], "all typed import CALLs")
            bindings.append({"caller": caller["label"], "provider": provider["label"], "name": name,
                "declaration": declaration, "exported": exported, "sites": sites})
    expected_names = {name for spec in config["objects"].values()
                      for name in spec["abi"]["metadata"]["source_export_order"]}
    expected_edges = {
        ("consumer", "find_packed", "native_linux_find_next_zero_bit_packed", 1),
        ("consumer", "find_packed", "native_linux_find_next_bit_packed", 1),
        ("consumer", "packed", "native_linux_bitmap_weight_packed", 2),
        ("find_packed", "find_provider", "_find_next_bit", 1),
        ("find_packed", "find_provider", "_find_next_zero_bit", 1),
        ("packed", "weight_provider", "__bitmap_weight", 1)}
    actual_edges = {(x["caller"], x["provider"], x["name"], len(x["sites"])) for x in bindings}
    h.need(len(records) == 6 and len(definitions) == 12 and set(definitions) == expected_names
           and len(bindings) == 6 and actual_edges == expected_edges
           and sum(len(x["sites"]) for x in bindings) == 7, "exact six-object typed graph")
    return {"status": "PASS", "objects": records, "bindings": bindings,
        "exports": 12, "imports": 6, "actual_external_CALL_relocations": 7,
        "native_prelink_executions": 0,
        "scope": "Six fixed original objects; original ELF/metadata/CALL readers with one exact two-name u32 predicate; physical link separately checked."}

def metadata_controls(h, objects, graph, baseline, elf):
    """Whole ordinary byte controls. Modified objects are never linked or executed."""
    results = []
    weight_names = {b"native_linux_bitmap_weight_packed", b"__bitmap_weight"}
    weight_records = other_records = 0
    baseline_accepts = []
    for label, raw in objects.items():
        accepted = graph["object_record"](raw, elf, label, "unchanged fixed object", label + ".o")
        h.need(accepted["metadata"]["section"] == ".hia.abi", "exact mixed metadata section")
        if label in ("consumer", "packed", "weight_provider"):
            try:
                baseline["object_record"](raw, elf, label, "original u32 rejection control", label + ".o")
            except ValueError as error:
                h.need(str(error) == "record type/effect", "original reader rejects the u32 tuple")
                results.append({"case": label + "-original-reader-u32", "status": "REJECTED",
                    "object": h.identity(raw), "error": str(error), "mutated": False})
            else:
                raise ValueError("original restricted reader unexpectedly accepted u32")
        else:
            original = baseline["object_record"](raw, elf, label, "unchanged original predicate", label + ".o")
            h.need(original["metadata"] == accepted["metadata"], "original non-weight metadata unchanged")
            baseline_accepts.append(label)
        section = elf(raw)["sections"][".hia.abi"]
        count = int.from_bytes(section["data"][16:24], "little")
        for index in range(count):
            record = section["offset"] + 32 + index * 320
            kind = int.from_bytes(raw[record:record + 8], "little")
            length = int.from_bytes(raw[record + 8:record + 16], "little")
            name = raw[record + 168:record + 168 + length]
            if name in weight_names:
                weight_records += 1
                mutations = [
                    ("arity-one", 16, 1, "record type/effect"),
                    ("arity-three", 16, 3, "record type/effect"),
                    ("mutable-buffer", 40, 7, "record type/effect"),
                    ("u64-count", 48, 1, "record type/effect"),
                    ("buffer-count", 48, 6, "record type/effect"),
                    ("u64-result", 24, 1, "record type/effect"),
                    ("write-effect", 32, 14, "record type/effect"),
                    ("wrong-contract", 312, 0, "record header"),
                    ("unused-parameter", 56, 1, "record type/effect"),
                    ("wrong-CALL-count", 304, 0 if kind == 1 else 1,
                     "import CALL count" if kind == 1 else "export extent")]
            else:
                other_records += 1
                mutations = [("u32-not-admitted-for-other-name", 40, 3, "record type/effect")]
            for case, offset, value, expected_error in mutations:
                at = record + offset
                original = int.from_bytes(raw[at:at + 8], "little")
                h.need(original != value, "negative control changes one exact u64")
                changed = raw[:at] + value.to_bytes(8, "little") + raw[at + 8:]
                try:
                    graph["object_record"](changed, elf, label, "inert metadata negative control", label + ".o")
                except ValueError as error:
                    h.need(str(error) == expected_error, "exact metadata rejection: " + case)
                    results.append({"case": label + "-record-" + str(index) + "-" + case,
                        "status": "REJECTED", "symbol": name.decode("ascii"),
                        "object": h.identity(raw), "changed": h.identity(changed),
                        "absolute_offset": at, "original_u64": original, "replacement_u64": value,
                        "error": str(error), "mutated": True})
                else:
                    raise ValueError("invalid mixed metadata accepted: " + case)
    h.need(weight_records == 4 and other_records == 14 and len(results) == 57
           and sum(row["mutated"] for row in results) == 54, "all 18 records and 57 controls")
    h.need(baseline_accepts == ["baseline", "find_packed", "find_provider"],
           "three old non-weight objects retain original predicate")
    return {"status": "PASS", "positive_objects": 6, "weight_records": 4,
        "other_records": 14, "rejected": 57, "rejections": results,
        "original_restricted_reader_accepts": baseline_accepts,
        "actual_original_objects": {label: h.identity(raw) for label, raw in objects.items()},
        "modified_objects_linked_or_executed": 0}

def qualify_saved_objects(h, files, config, frame, elf):
    objects, signatures, canonical, receipts = {}, {}, {}, []
    for label in config["object_order"]:
        spec = config["objects"][label]
        raw = files["object_" + label]
        source = files["source_" + label]
        h.need(h.identity(raw) == spec["object_identity"] and
               h.identity(source) == spec["source_identity"], "fixed whole object and source: " + label)
        signatures[label] = frame["source_signatures"](source, spec["abi"], spec["configuration"])
        canonical[label] = frame["canonical_object"](raw, spec["abi"]["metadata"], spec["configuration"])
        origin = spec["origin"]
        prior = json.loads(files[origin["report"]])
        h.need(prior["schema"] == origin["schema"] and prior["status"] == origin["status"],
               "unchanged complete prior report")
        old_label = origin["label"]
        h.need(prior[origin["canonical_key"]][old_label] == canonical[label],
               "all original canonical observations match saved bytes")
        h.need(prior[origin["signatures_key"]][old_label] == json.loads(h.serial(signatures[label])),
               "all original source signatures match")
        if origin["object_field"] == "typed_link":
            rows = [r for r in prior["typed_link"]["objects"] if r["label"] == old_label]
            h.need(len(rows) == 1 and rows[0]["identity"] == h.identity(raw),
                   "whole previously qualified typed object")
        else:
            h.need(prior["objects"][old_label] == h.identity(raw), "whole original compile object")
        checked_commands = []
        for command_label in origin["compiler_labels"]:
            commands = [r for r in prior["commands"] if r["label"] == command_label]
            h.need(len(commands) == 1, "unique original compiler receipt")
            command = commands[0]
            h.need(command["started"] is True and command["exit_code"] == 0
                   and command["stdin"] == h.identity(source) and command["stdout"] == h.identity(raw)
                   and command["stderr"] == h.identity(b"") and command["timeout_seconds"] == 120
                   and command["environment"] == {"LC_ALL": "C", "PATH": ""},
                   "saved original compiler bytes and bounded call")
            checked_commands.append(command)
        if label == "find_provider":
            h.need(not checked_commands and prior["provider_compiler_invocations"] == 0,
                   "retained provider is not mislabeled a fresh compilation")
        else:
            h.need(len(checked_commands) == 2, "two previously completed original compiles")
        receipts.append({"label": label, "source": h.identity(source), "object": h.identity(raw),
            "original_report": h.identity(files[origin["report"]]), "original_label": old_label,
            "checked_original_compiler_receipts": checked_commands,
            "new_compiler_invocations": 0})
        objects[label] = raw
    h.need(sum(len(x["checked_original_compiler_receipts"]) for x in receipts) == 10,
           "five original compile pairs plus one retained original provider")
    return objects, signatures, canonical, receipts

def observe(h, options, repository, config, config_path, config_raw, helper_raw):
    h.INPUTS = {}
    h.TOOLS = []
    h.EXPANDED_TAR_CHARGE = 0
    h.QUIESCENT = True
    h.OWN_ROOT = False
    h.REPORT = {
        "schema": "heptakernel.pmm-bitmap-weight-six-object-native-observation.v1",
        "status": "STARTED", "commands": [], "native": [],
        "actual_HIA_compiler_calls": 0, "actual_GCC_builds": 0,
        "actual_native_runs": 0, "completed_native_entries": 0,
        "actual_native_entries": 0, "all_six_objects_reused": True,
        "original_bootstrap_replayed": False, "automatic_retry": False,
        "kernel_or_guest_activation": False, "full_linux_complete": False,
        "system_library_complete_custody": False, "configuration": h.identity(config_raw),
        "source_checkpoint": config["source_checkpoint"],
        "helper_entry_points_not_called": ["main", "session", "archive_results", "typed_graph",
                                           "authored", "unpack", "compiler_call"]}
    h.need(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 host")
    h.need(config["schema"] == "heptakernel.pmm-bitmap-weight-six-object-native-configuration.v1"
           and config["status"] == "SOURCE_ONLY" and config["actual"] is None
           and config["native_qualified"] is False, "original inert configuration")
    h.need(config["object_order"] == ["baseline", "consumer", "find_packed", "find_provider",
                                     "packed", "weight_provider"], "six exact object order")
    requested = Path(options.output).absolute()
    h.need(not requested.exists() and not requested.is_symlink(), "fresh output")
    h.ROOT = requested.resolve(strict=False)
    h.need(not h.ROOT.exists() and not h.ROOT.is_symlink()
           and not h.ROOT.is_relative_to(repository) and not repository.is_relative_to(h.ROOT),
           "fresh output disjoint from complete fixed checkout")
    expected_checkout = {Path(__file__).resolve(strict=True), config_path.resolve(strict=True)}
    external = set()
    def admit(path, expected=None, role=None):
        canonical = path.resolve(strict=True)
        h.need(not path.is_symlink() and not canonical.is_relative_to(h.ROOT),
               "ordinary external input disjoint from output")
        raw = h.take(canonical, expected)
        if str(canonical) not in external:
            external.add(str(canonical))
            h.TOOLS.append({"path": str(canonical), **h.INPUTS[str(canonical)], "role": role})
        return canonical, raw
    _, own_raw = admit(Path(__file__), role="coordinator")
    h.need(re.fullmatch(r"[0-9a-f]{40}", os.environ.get("HEPTAKERNEL_OBSERVER_GIT_BLOB", "")) is not None
           and h.identity(own_raw)["git_blob"] == os.environ["HEPTAKERNEL_OBSERVER_GIT_BLOB"],
           "exact launched observer source identity")
    admit(config_path, CONFIGURATION, "configuration")
    files = {}
    saved_names = set()
    for role, row in config["inputs"].items():
        relative = Path(row["path"])
        saved = Path(row["saved_path"])
        h.need(not relative.is_absolute() and relative.as_posix() == row["path"]
               and ".." not in relative.parts and "\\" not in row["path"]
               and not saved.is_absolute() and saved.as_posix() == row["saved_path"]
               and ".." not in saved.parts and "\\" not in row["saved_path"]
               and row["saved_path"] not in saved_names, "unique exact relative input and snapshot path")
        saved_names.add(row["saved_path"])
        path = repository / relative
        h.need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(repository),
               "repository-local fixed input")
        canonical, files[role] = admit(path, row, role)
        expected_checkout.add(canonical)
    actual_checkout = set()
    for path in repository.rglob("*"):
        h.need(not path.is_symlink(), "no fixed-checkout symlinks")
        if path.is_dir():
            continue
        h.need(path.is_file(), "ordinary fixed-checkout entry")
        actual_checkout.add(path.resolve(strict=True))
    h.need(actual_checkout == expected_checkout and len(actual_checkout) == 34,
           "complete 34-file checkout charged with no unlisted files")
    h.need(files["runner"] == helper_raw, "whole loaded helper identity")
    tools = {}
    for role, row in config["measured_tools"].items():
        path, _ = admit(Path(row["path"]), row, "host-" + role)
        tools[role] = {"path": str(path), **h.INPUTS[str(path)]}
    h.need(Path(sys.executable).resolve(strict=True) == Path(tools["python"]["path"]),
           "measured actual Python executable")
    h.REPORT["environment"] = {"python": sys.version, "uid": os.getuid(), "gid": os.getgid(),
        "platform": platform.platform(), "tools": tools, "system_library_complete_custody": False}
    h.REPORT["source"] = h.identity(own_raw)
    h.REPORT["complete_fixed_checkout"] = sorted(map(str, actual_checkout))
    h.budget(h.MIB)
    os.umask(0o077)
    h.ROOT.parent.mkdir(parents=True, exist_ok=True)
    h.ROOT.mkdir(mode=0o700)
    h.OWN_ROOT = True
    h.save("control/coordinator.py", own_raw)
    h.save("control/configuration.json", config_raw)
    for role, row in config["inputs"].items():
        h.save(row["saved_path"], files[role])
    h.save("environment.json", h.serial(h.REPORT["environment"]))
    frame = h.load_selected(files["frame"],
        {"need", "identity", "source_signatures", "canonical_object"},
        {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"}, "frame-data-only")
    relation = json.loads(files["graph_relation"])
    h.need(len(relation["patches"]) == 1, "one exact mixed metadata predicate")
    patch = relation["patches"][0]
    graph_text = files["graph"].decode()
    h.need(h.identity(files["graph"]) == relation["candidate"]
           and h.identity(files["graph_baseline"]) == relation["original"]
           and graph_text.count(patch["after"]) == 1
           and graph_text.replace(patch["after"], patch["before"]).encode() == files["graph_baseline"],
           "complete original graph inverse")
    graph = h.load_selected(files["graph"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"}, "mixed-graph")
    baseline_graph = h.load_selected(files["graph_baseline"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"}, "original-restricted-graph")
    elf = h.load_selected(files["elf"], {"sha", "elf"}, set(), "elf")["elf"]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (h.MAX_FILE, h.MAX_FILE))
    (h.ROOT / "native/tmp").mkdir(parents=True)
    pmm_oracle = h.load_selected(files["old_pmm_oracle"], {"oracle"},
        {"MAGIC", "PAGE", "LIMIT"}, "original-PMM-bit-oracle")["oracle"]
    weight_oracle = h.load_selected(files["weight_oracle"],
        {"need", "identity", "fnv1a64", "intended_bit", "review_fixture"}, set(), "original-weight-bit-oracle")["review_fixture"]
    combined = h.load_selected(files["oracle"], {"need", "identity", "review"}, set(), "combined-fixed-data")["review"]
    fixture_report, expected_stdout = combined(files["pmm_fixture"], json.loads(files["pmm_cases"]),
        files["weight_fixture"], json.loads(files["weight_cases"]), pmm_oracle, weight_oracle)
    h.need(fixture_report["status"] == "FIXED_DATA_ORACLES_PASS"
           and fixture_report["total_native_entries"] == 12136
           and fixture_report["pmm_native_entries"] == 3648 and fixture_report["packed_native_entries"] == 8488
           and fixture_report["original_pmm_stdout"] == {
               "bytes": 30704, "sha256": "63fda04c272adf8c1a005b508215fb35cfdaa667f8e29247efc079e0de19f569",
               "git_blob": "3ff80d40ecb20912ff034718cc0832865b849156"}
           and expected_stdout == files["expected_stdout"], "complete fixed-data counts and exact original 608 transcript")
    h.REPORT["fixture_data_review"] = {
        key: value for key, value in fixture_report.items() if key not in ("pmm_witnesses", "packed_witnesses")}
    h.save("fixture-data-review.json", h.serial(fixture_report))
    h.REPORT["expected_native_stdout"] = h.identity(expected_stdout)
    objects, signatures, canonical, receipts = qualify_saved_objects(h, files, config, frame, elf)
    h.REPORT["source_signatures"] = signatures
    h.REPORT["canonical_objects"] = canonical
    h.REPORT["reuse_receipts"] = receipts
    h.REPORT["objects"] = {label: h.identity(raw) for label, raw in objects.items()}
    h.save("canonical-objects.json", h.serial(canonical))
    h.save("reuse-receipts.json", h.serial(receipts))
    h.REPORT["metadata_negative_controls"] = metadata_controls(h, objects, graph, baseline_graph, elf)
    h.save("metadata-negative-controls.json", h.serial(h.REPORT["metadata_negative_controls"]))
    h.REPORT["typed_link"] = typed_graph(h, objects, graph, elf, config)
    h.save("typed-link.json", h.serial(h.REPORT["typed_link"]))
    whole_metadata = b"".join(elf(raw)["sections"][".hia.abi"]["data"] for raw in objects.values())
    h.need(len(whole_metadata) == 5952, "all six original metadata sections")
    object_paths = {label: h.ROOT / config["inputs"]["object_" + label]["saved_path"] for label in objects}
    gcc = tools["gcc"]["path"]
    version = h.invoke("gcc-version", [gcc, "-dumpfullversion"], 10, h.MIB)
    h.need(re.fullmatch(rb"14(?:\.[0-9]+){1,2}\n", version) is not None, "GCC major version 14")
    h.REPORT["GCC_version"] = version.decode().strip()
    binary = h.ROOT / "native/guarded"
    argv = [gcc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-builtin", "-fno-strict-aliasing", "-fwrapv", "-fno-trapv",
        "-fno-pie", "-no-pie", "-Wl,-z,noexecstack", "-save-temps=obj",
        str(h.ROOT / "source/guarded.c")]
    argv.extend(str(object_paths[label]) for label in config["object_order"])
    argv.extend(["-o", str(binary)])
    h.invoke("gcc-build", argv, 120, 8 * h.MIB)
    binary.chmod(0o500)
    native_raw = h.read(binary)[0]
    h.REPORT["physical_link"] = h.linked_bytes(native_raw, objects, elf)
    h.need(h.REPORT["physical_link"]["whole_metadata"] == h.identity(whole_metadata)
           and sum(len(x["relocations"]) for x in h.REPORT["physical_link"]["bindings"]) == 7,
           "whole 5952 metadata and seven declared linked CALLs")
    h.save("physical-link.json", h.serial(h.REPORT["physical_link"]))
    output = h.invoke("native-guarded", [str(binary), str(h.ROOT / "source/pmm-fixture.bin"),
        str(h.ROOT / "source/weight-fixture.bin")], 60, 2 * h.MIB)
    h.need(output == expected_stdout, "complete exact 6073-line guarded transcript")
    h.REPORT["native"].append({"status": "PASS", "optimization": "-O2",
        "PMM": {"cases": 608, "placements": 3, "implementations": 2, "entries": 3648},
        "packed_capacity": {"cases": 1414, "placements": 3, "functions": 2,
            "ordinary_entries": 8484, "zero_inaccessible_pointer_entries": 4, "entries": 8488,
            "packed_entries": 4244, "provider_valid_prefix_entries": 4244},
        "direct_native_entries": 12136, "stdout": h.identity(output), "native_image": h.identity(native_raw),
        "internal_import_invocations_not_in_direct_total": True})
    h.REPORT["completed_native_entries"] = 12136
    h.need(h.read(binary)[0] == native_raw, "linked binary unchanged")
    for label, raw in objects.items():
        h.need(h.read(object_paths[label])[0] == raw, "reused original object unchanged")
    for role, row in config["inputs"].items():
        h.need(h.read(h.ROOT / row["saved_path"])[0] == files[role], "complete saved input unchanged")
    for name, wanted in h.INPUTS.items():
        h.need(h.read(Path(name))[1] == wanted, "whole fixed input/tool reread: " + name)
    h.need(h.QUIESCENT and len(h.REPORT["commands"]) == 3
           and [r["label"] for r in h.REPORT["commands"]] == ["gcc-version", "gcc-build", "native-guarded"],
           "one exact three-command campaign, no compiler calls")
    h.REPORT.update(status="SIX_ORIGINAL_OBJECTS_PMM_AND_PACKED_GUARDED_12136_PASS",
        actual_native_entries=12136, all_inputs_and_measured_tools_reread=True)

def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
            not sys.flags.optimize and __debug__):
        raise SystemExit("Use Python -I -S -B with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    options = parser.parse_args()
    repository = Path(__file__).resolve(strict=True).parent.parent
    config_path = repository / "tools/pmm_bitmap_integrity_weight_native.json"
    config_raw = bootstrap_read(config_path, CONFIGURATION)
    config = json.loads(config_raw)
    helper_path = repository / config["inputs"]["runner"]["path"]
    helper_raw = bootstrap_read(helper_path, config["inputs"]["runner"])
    h = types.ModuleType("pmm_weight_frozen_support")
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
    h.REPORT["actual_HIA_compiler_calls"] = 0
    h.REPORT["actual_GCC_version_queries"] = sum(r.get("started") is True and
        r["label"] == "gcc-version" for r in commands)
    h.REPORT["actual_GCC_builds"] = sum(r.get("started") is True and
        r["label"] == "gcc-build" for r in commands)
    h.REPORT["actual_native_runs"] = sum(r.get("started") is True and
        r["label"].startswith("native-") for r in commands)
    if h.REPORT["actual_native_runs"] and h.REPORT["status"] != "SIX_ORIGINAL_OBJECTS_PMM_AND_PACKED_GUARDED_12136_PASS":
        h.REPORT["actual_native_entries"] = None
    h.REPORT["inputs"] = h.INPUTS
    if h.OWN_ROOT:
        try:
            h.REPORT["budget_before_report"] = h.budget()
            h.save("report.json", h.serial(h.REPORT))
            h.budget()
        except BaseException as error:
            print("PMM_WEIGHT_REPORT_FAILURE " + repr(error), file=sys.stderr)
            status = 1
    print("PMM_WEIGHT_RESULT " + json.dumps({"status": h.REPORT["status"],
        "output": str(h.ROOT), "actual_HIA_compiler_calls": h.REPORT["actual_HIA_compiler_calls"],
        "actual_native_runs": h.REPORT["actual_native_runs"],
        "actual_native_entries": h.REPORT["actual_native_entries"],
        "automatic_retry": False}, sort_keys=True), flush=True)
    return status

if __name__ == "__main__":
    raise SystemExit(main())
