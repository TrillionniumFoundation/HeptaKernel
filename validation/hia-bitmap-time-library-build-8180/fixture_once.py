#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the qualified bitmap/time inventory and narrow bool/pure admission without child processes."""
from pathlib import Path
import argparse
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess

EXPECTED_INPUTS = {
    "builder": {
        "bytes": 33011,
        "sha256": "415727a8905b051c20dfa0fc021afa8d0e39970a7625fda0a289c751e6999a3f",
        "git_blob": "9409ff448da41343935c761ab458cefb1dce706a"
    },
    "base_builder": {
        "bytes": 33005,
        "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
        "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
    },
    "core_manifest": {
        "bytes": 16096,
        "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
        "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
    },
    "scalar_history_manifest": {
        "bytes": 6841,
        "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
        "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
    },
    "supplemental_manifest": {
        "bytes": 21960,
        "sha256": "91f28738a878dbf79a038d302a8a746699088a35fcfc39cb30dd50ef8203d132",
        "git_blob": "a3dd1c045105eeb33873f412500c51a62fbf8ee2"
    },
    "make_module": {
        "bytes": 1101,
        "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
        "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
    },
    "source_bitmap-initialize": {
        "bytes": 2548,
        "sha256": "d333965ea659cc1bc182117060d0a2683b524fd1aaa5628e925f89dc08c18bc6",
        "git_blob": "b77f33f0e37961585136dcc7b9e28d9f817f00e0"
    },
    "object_bitmap-initialize": {
        "bytes": 4269,
        "sha256": "246d23cf01e8fee49671812b56faa42401c267cfa46ba79c8af6856341e5dc39",
        "git_blob": "167102ac3662545060122daf246076fb27889f1c"
    },
    "source_bitmap-empty-full": {
        "bytes": 878,
        "sha256": "5c811282da53a49a9a9b53fe44a84a7b058e6fbaca842118166a8e9d0e3565a4",
        "git_blob": "c1025f294f7a5a8fe338b0d8a59ebd3982d9288a"
    },
    "object_bitmap-empty-full": {
        "bytes": 3617,
        "sha256": "c3e7957ac0681e2e6f1e89ce1f59a7fd065fe7e526183f989a6a9e2d42a465c4",
        "git_blob": "86df726afd87204b0261538bc09c9053289012ec"
    },
    "source_bitmap-range-packed": {
        "bytes": 5133,
        "sha256": "93f1b4e206fb4a882308c9958a774181714264a51449596428c6102bf2346566",
        "git_blob": "216f53fb8cb944420a3a355e2905f3febd26cd20"
    },
    "object_bitmap-range-packed": {
        "bytes": 6881,
        "sha256": "32637be1420ecb635e6219b311b97f3d99e8ab9d7576fb70b2607b59d6b8ae4d",
        "git_blob": "e55a4359900dcf0f55627ea59a301dd58207c67c"
    },
    "source_bitmap-copy-complement-packed": {
        "bytes": 6896,
        "sha256": "fe0b516b5c93820a9b26b465f2a403185944f4dda596be59b6b47d90effdd322",
        "git_blob": "1b2de6a5d6060ff20f0f03786ec03b70f9779062"
    },
    "object_bitmap-copy-complement-packed": {
        "bytes": 11001,
        "sha256": "22312c0d1338966944fd7ce6f1bf3900bebebe83b6318714dc6875faf776980d",
        "git_blob": "5d6ab4e03fa194208ffaf35c2ae1f971e0f53d8e"
    },
    "source_bitmap-shift-inplace-packed": {
        "bytes": 11644,
        "sha256": "c6b9b946cc0ff3c7d01ac705b7d6cc120db3970240f3c2aa209968b10a482be2",
        "git_blob": "3d0e2796f02bae2b131c1ace0fc85e630893b9f4"
    },
    "object_bitmap-shift-inplace-packed": {
        "bytes": 14745,
        "sha256": "3ad6a3244f0f45a0ea099bc85f054a0542e6bab795eb3b5f9b644a6bbf235d75",
        "git_blob": "786e510f6da42f5d199f235777f9d43cc82b4087"
    },
    "source_bitmap-logic-inplace-words": {
        "bytes": 4178,
        "sha256": "a44b252acc168a1383ac4811a8430af06bdff758c5207219ff4eaae8294127c1",
        "git_blob": "862977179e4737fd3d1b7e1212e65492196daab2"
    },
    "object_bitmap-logic-inplace-words": {
        "bytes": 6797,
        "sha256": "81793a6392d1a29ddaada0ffe443541220e40167d33029eca466f048df8e7eef",
        "git_blob": "f64b933a963b1302702ca414e7a155c903128279"
    },
    "source_time-predicates": {
        "bytes": 4788,
        "sha256": "f3e974cb000bd0840f3dd8162e77f3a7c46274654888855250422b8e6ea301d4",
        "git_blob": "19fa2ecba1161d327b310280e9103b04ff422fdf"
    },
    "object_time-predicates": {
        "bytes": 10585,
        "sha256": "c9c42ec71745c090c094b5d9ed231dc8fca9c5de386617fd45c7067e0419cdb9",
        "git_blob": "99a90e2fa699d7f2a6d31eb33dcc3efc1bf15fe1"
    },
    "source_find-bit": {
        "bytes": 6205,
        "sha256": "1e6d28c33c3b5e7826b051529c14f6ca91a831bcd43948f513c8216a23d2d1c8",
        "git_blob": "e23078d8cf68932002bdc6d9ebf8673129fa2f88"
    },
    "object_find-bit": {
        "bytes": 8813,
        "sha256": "3f6850b0402ef1de8ca6c4326bef4b8b5fb9528450a768a9363f8011ed185a29",
        "git_blob": "427c5f2858c11a2b79ccc8ac4d818e85afb86099"
    }
}
PLANNED_CASES = 51
ALL_IDS = ["bitmap-initialize","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates","find-bit"]
SELECTED_IDS = ["bitmap-initialize","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates"]
RESOLVED_IDS = ["bitmap-initialize","find-bit","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates"]
SOURCE_PATHS = {
    "bitmap-initialize": "src/linux_bitmap_initialize.hepta.in",
    "bitmap-empty-full": "src/linux_bitmap_empty_full.hepta.in",
    "bitmap-range-packed": "src/linux_bitmap_range_packed.hepta.in",
    "bitmap-copy-complement-packed": "src/linux_bitmap_copy_complement_packed.hepta.in",
    "bitmap-shift-inplace-packed": "src/linux_bitmap_shift_inplace_packed.hepta.in",
    "bitmap-logic-inplace-words": "src/linux_bitmap_logic_inplace_words.hepta.in",
    "time-predicates": "src/linux_time_predicates.hepta.in",
    "find-bit": "src/linux_find_bit.hepta.in"
}
BUILDER_CONTEXTS = [
    [
        "need(type(row[\"result\"]) is int and row[\"result\"] in (1, 3), \"Result type code\")",
        "need(type(row[\"result\"]) is int and row[\"result\"] in (1, 3, 5), \"Result type code\")"
    ],
    [
        "need(type(row[\"effects\"]) is int and row[\"effects\"] in (8, 10, 12, 14), \"Ordinary effect mask\")",
        "need(type(row[\"effects\"]) is int and row[\"effects\"] in (0, 8, 10, 12, 14), \"Ordinary effect mask\")"
    ]
]


def check(value, message):
    if not value:
        raise AssertionError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_regular(path):
    before = path.lstat()
    check(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "regular fixture input")
    check(before.st_size <= 1024 ** 2, "fixture input size")
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)
    with path.open("rb") as stream:
        check(fields(os.fstat(stream.fileno())) == fields(before), "fixture input open identity")
        raw = stream.read(1024 ** 2 + 1)
        after_fd = os.fstat(stream.fileno())
    check(len(raw) <= 1024 ** 2 and fields(before) == fields(after_fd) == fields(path.lstat()),
          "fixture input changed")
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **identity(raw)}


def metadata_for(row):
    exports, imports = row["exports"], row.get("imports", [])
    keys = ("parameters", "result", "effects", "call_sites")
    metadata = {"source_export_order": [x["name"] for x in exports],
                "source_import_order": [x["name"] for x in imports],
                "exports": {x["name"]: {k: x[k] for k in keys} for x in exports},
                "imports": {x["name"]: {k: x[k] for k in keys} for x in imports}}
    profile = {"section": ".hia.abi", "magic": "HIALVW01", "contract": 1,
               "records": len(exports) + len(imports),
               "external_calls": sum(x["call_sites"] for x in imports)}
    return metadata, profile


def define_cases(module, core, history, supplemental, objects, make_text, paths, output, counters, original_bytes):
    cases = []
    def positive(name, function):
        cases.append((name, function, None))
    def negative(name, function, expected):
        cases.append((name, function, expected))
    def component(data, identifier):
        return next(row for row in data["components"] if row["id"] == identifier)
    def selection(data, requested, wanted):
        plan = module.resolve_components(data, requested)
        check(plan["resolved"] == wanted, "exact dependency resolution")
        check([row["id"] for row in module.select_components(data, requested)] == wanted,
              "public selector interface")
        check(len(wanted) == len(set(wanted)), "resolved provider deduplication")
        return {"requested": plan["requested"], "resolved": plan["resolved"],
                "planned_HIA_compiler_calls": 2 * len(wanted)}
    def validate_inventory():
        for data in (core, history, supplemental):
            module.validate_manifest(data)
        check([row["id"] for row in supplemental["components"]] == ALL_IDS,
              "exact eight-entry inventory")
        check(len(core["components"]) == 10 and
              [row["id"] for row in history["components"]] ==
              ["generic-qualified", "bit-scan", "reciprocal"],
              "explicit unchanged primary and historical scalar snapshots")
        for key in ("schema", "source_profile", "compiler", "metadata_profile"):
            check(core[key] == history[key] == supplemental[key], "common profile: " + key)
        imports = [row for row in supplemental["components"] if row.get("imports", [])]
        check([row["id"] for row in imports] == ["bitmap-empty-full"], "one declared consumer")
        check([row["provider"] for row in imports[0]["imports"]] == ["find-bit", "find-bit"],
              "both consumer imports use fixed provider")
        check(sum(len(row["exports"]) for row in supplemental["components"]) == 28,
              "twenty-eight exports")
        return {"inventory": 8, "targets": 7, "providers": 1, "exports": 28, "imports": 2}
    def exact_builder_change():
        base = original_bytes["base_builder"]
        for before, after in BUILDER_CONTEXTS:
            before, after = before.encode("ascii"), after.encode("ascii")
            check(base.count(before) == 1, "unique original builder context")
            base = base.replace(before, after)
        check(base == original_bytes["builder"], "only two complete builder line changes")
        return {"literal_contexts": 2, "rest_of_builder_unchanged": True}
    def preserve_primary():
        check(module.MAX_COMPONENTS == 10 and module.MAX_MANIFEST_COMPONENTS == 64,
              "unchanged invocation and inventory limits")
        check(module.DEFAULT_MANIFEST == paths["core_manifest"], "CLI primary default unchanged")
        default = "HIA_LIBRARY_MANIFEST ?= compatibility/hia-library-components.json"
        check(make_text.splitlines().count(default) == 1, "primary Make default unchanged")
        check(make_text.count('--manifest "$$HIA_LIBRARY_MANIFEST"') == 2,
              "quoted manifest forwarding unchanged")
        check(selection(core, "all", module.resolve_components(core, "all")["resolved"])
              ["planned_HIA_compiler_calls"] == 20, "primary ten closure still bounded")
        return {"primary_components": 10, "historical_scalar_snapshot": 3,
                "maximum_resolved": 10, "maximum_compiler_calls": 20,
                "Make_checked_as_source_only": True}
    def canonical_saved(identifier):
        row = component(supplemental, identifier)
        raw = objects[identifier]
        metadata, profile = metadata_for(row)
        actual = module.canonical_object(raw, metadata, profile, row.get("expected_relocations", []))
        for key, value in (("expected_object", identity(raw)),
                           ("expected_text", actual["text"]),
                           ("expected_metadata", actual["metadata"])):
            check(all(value[field] == row[key][field] for field in ("bytes", "sha256")),
                  "complete qualified bytes: " + identifier + ":" + key)
        return {"component": identifier, "object": identity(raw),
                "canonical": actual, "machine_code_executed": False}
    def cli_list():
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = module.main(["--manifest", str(paths["supplemental_manifest"]), "--list"])
        counters["intercepted_or_listing_CLI_entries"] += 1
        check(result == 0, "CLI list result")
        listed = json.loads(stdout.getvalue(), object_pairs_hook=module.unique_object,
                            parse_constant=module.reject_constant)
        check([row["id"] for row in listed["components"]] == ALL_IDS, "CLI exact inventory")
        return {"listed_components": 8, "compiler_calls": 0}
    def cli_selected_dispatch():
        destination = output / "never-started-build"
        check(not destination.exists() and not destination.is_symlink(), "dispatch destination absent")
        original_build, seen = module.build, []
        def capture(args, manifest, raw, record, selected):
            counters["intercepted_build_calls"] += 1
            check(Path(args.manifest) == paths["supplemental_manifest"], "explicit CLI manifest")
            check(manifest == supplemental and record["path"] == str(paths["supplemental_manifest"]),
                  "complete explicit manifest loaded")
            check([row["id"] for row in selected] == RESOLVED_IDS, "seven targets plus fixed provider")
            check(args.components == ",".join(SELECTED_IDS) and args.output == str(destination),
                  "exact selected request preserved")
            seen.append({"requested": SELECTED_IDS, "resolved": [row["id"] for row in selected],
                         "manifest_git_blob": identity(raw)["git_blob"]})
            return 0
        module.build = capture
        try:
            result = module.main(["--manifest", str(paths["supplemental_manifest"]),
                                  "--components", ",".join(SELECTED_IDS),
                                  "--compiler", "/unused-in-memory-fixture-compiler",
                                  "--compiler-sha256", supplemental["compiler"]["sha256"],
                                  "--output", str(destination)])
        finally:
            module.build = original_build
        counters["intercepted_or_listing_CLI_entries"] += 1
        check(result == 0 and len(seen) == 1, "one intercepted CLI dispatch")
        check(not destination.exists() and not destination.is_symlink(), "no build output created")
        return {"dispatch": seen[0], "actual_build_calls": 0, "planned_real_compiler_calls": 16}
    def changed_export(identifier, field, value):
        data = copy.deepcopy(supplemental)
        component(data, identifier)["exports"][0][field] = value
        return module.validate_manifest(data)
    def changed_import(field, value):
        data = copy.deepcopy(supplemental)
        component(data, "bitmap-empty-full")["imports"][0][field] = value
        return module.validate_manifest(data)
    def canonical_changed(identifier, field, value):
        row = copy.deepcopy(component(supplemental, identifier))
        row["exports"][0][field] = value
        metadata, profile = metadata_for(row)
        return module.canonical_object(objects[identifier], metadata, profile,
                                       row.get("expected_relocations", []))
    def missing_provider():
        data = copy.deepcopy(supplemental)
        data["components"] = [row for row in data["components"] if row["id"] != "find-bit"]
        return module.validate_manifest(data)
    def duplicate_export():
        data = copy.deepcopy(supplemental)
        component(data, "bitmap-initialize")["exports"][0]["name"] = "bitmap_empty"
        return module.validate_manifest(data)
    def dependency_cycle():
        data = copy.deepcopy(supplemental)
        row = component(data, "find-bit")
        row["imports"] = [{"name": "bitmap_empty", "parameters": [6, 3], "result": 5,
                           "effects": 10, "call_sites": 1, "provider": "bitmap-empty-full", "contract": 1}]
        row["expected_relocations"] = [{"offset": 1, "import": "bitmap_empty", "type": 4, "addend": -4}]
        row["expected_metadata"]["bytes"] += 320
        return module.validate_manifest(data)
    def missing_relocation():
        data = copy.deepcopy(supplemental)
        component(data, "bitmap-empty-full")["expected_relocations"].pop()
        return module.validate_manifest(data)
    def wrong_relocation_type():
        data = copy.deepcopy(supplemental)
        component(data, "bitmap-empty-full")["expected_relocations"][0]["type"] = 2
        return module.validate_manifest(data)

    positive("eight-entry-qualified-inventory", validate_inventory)
    positive("only-two-builder-admission-lines-change", exact_builder_change)
    positive("primary-default-Make-and-caps-unchanged", preserve_primary)
    positive("seven-targets-resolve-eight-with-provider", lambda: selection(
        supplemental, ",".join(SELECTED_IDS), RESOLVED_IDS))
    positive("supplemental-all-resolves-eight-in-memory", lambda: selection(
        supplemental, "all", RESOLVED_IDS))
    positive("empty-full-alone-includes-find-bit", lambda: selection(
        supplemental, "bitmap-empty-full", ["find-bit", "bitmap-empty-full"]))
    positive("shared-explicit-provider-is-deduplicated", lambda: selection(
        supplemental, "bitmap-empty-full,find-bit", ["find-bit", "bitmap-empty-full"]))
    for identifier in ALL_IDS:
        positive("canonical-whole-" + identifier,
                 lambda identifier=identifier: canonical_saved(identifier))
    positive("CLI-list-eight-without-build", cli_list)
    positive("CLI-select-seven-resolve-eight-intercepted", cli_selected_dispatch)
    for value, label in ((False, "false"), (True, "true")):
        negative("reject-Python-bool-result-" + label,
                 lambda value=value: changed_export("time-predicates", "result", value),
                 "Result type code")
    for value, label in ((False, "false"), (True, "true")):
        negative("reject-Python-bool-effects-" + label,
                 lambda value=value: changed_export("time-predicates", "effects", value),
                 "Ordinary effect mask")
    for value in (0, 2, 4, 6, 7):
        negative("reject-unknown-result-code-" + str(value),
                 lambda value=value: changed_export("time-predicates", "result", value),
                 "Result type code")
    for value in (1, 2, 4, 6, 16):
        negative("reject-unknown-effect-mask-" + str(value),
                 lambda value=value: changed_export("time-predicates", "effects", value),
                 "Ordinary effect mask")
    negative("reject-Python-bool-parameter", lambda: changed_export(
        "time-predicates", "parameters", [True]), "Parameter type codes")
    negative("reject-unsupported-bool-parameter-code", lambda: changed_export(
        "time-predicates", "parameters", [5]), "Parameter type codes")
    negative("reject-Python-bool-import-contract", lambda: changed_import(
        "contract", True), "Import contract")
    negative("reject-Python-bool-export-call-count", lambda: changed_export(
        "time-predicates", "call_sites", False), "Export call count must be zero")
    negative("reject-import-result-provider-mismatch", lambda: changed_import(
        "result", 5), "Import/provider typed signature mismatch")
    negative("reject-pure-import-read-provider-mismatch", lambda: changed_import(
        "effects", 0), "Import/provider typed signature mismatch")
    negative("reject-time-bool-metadata-changed-to-u32", lambda: canonical_changed(
        "time-predicates", "result", 3), "complete canonical metadata")
    negative("reject-time-pure-metadata-changed-to-trap", lambda: canonical_changed(
        "time-predicates", "effects", 8), "complete canonical metadata")
    negative("reject-empty-full-bool-metadata-changed-to-u32", lambda: canonical_changed(
        "bitmap-empty-full", "result", 3), "complete canonical metadata")
    negative("reject-readwrite-metadata-changed-to-write", lambda: canonical_changed(
        "bitmap-logic-inplace-words", "effects", 12), "complete canonical metadata")
    negative("reject-write-metadata-changed-to-pure", lambda: canonical_changed(
        "bitmap-initialize", "effects", 0), "complete canonical metadata")
    negative("reject-zero-consumer-call-count", lambda: changed_import(
        "call_sites", 0), "Positive bounded import call count")
    negative("reject-missing-provider", missing_provider, "Missing dependency provider")
    negative("reject-duplicate-export-owner", duplicate_export, "Duplicate exported symbol")
    negative("reject-bool-typed-dependency-cycle", dependency_cycle, "Dependency cycle")
    negative("reject-repeated-explicit-selector", lambda: module.resolve_components(
        supplemental, "bitmap-initialize,bitmap-initialize"), "Select distinct explicit component identifiers")
    negative("reject-primary-name-in-supplement", lambda: module.resolve_components(
        supplemental, "crc32"), "Unknown component identifier")
    negative("reject-scalar-name-in-supplement", lambda: module.resolve_components(
        supplemental, "generic-qualified"), "Unknown component identifier")
    negative("reject-import-relocation-count-mismatch", missing_relocation,
             "Import relocation count differs from consumer call_sites")
    negative("reject-unsupported-PC32-relocation", wrong_relocation_type,
             "Only PLT32 CALL relocations with addend -4")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--objects", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    repo = Path(args.repo).resolve(strict=True)
    baseline = Path(args.baseline).resolve(strict=True)
    object_root = Path(args.objects).resolve(strict=True)
    paths = {"builder": repo / "tools/build_hia_libraries.py",
             "core_manifest": repo / "compatibility/hia-library-components.json",
             "supplemental_manifest": repo / "compatibility/hia-bitmap-time-library-components.json",
             "make_module": repo / "tools/hia_libraries.mk",
             "base_builder": baseline / "build_hia_libraries.py",
             "scalar_history_manifest": baseline / "scalar-three-components.json",
             "fixture": Path(__file__).resolve(strict=True)}
    for identifier, relative in SOURCE_PATHS.items():
        paths["source_" + identifier] = repo / relative
        paths["object_" + identifier] = object_root / (identifier + ".o.b64")
    output_request = Path(args.output)
    check(not output_request.exists() and not output_request.is_symlink(), "fresh fixture output")
    output = output_request.resolve(strict=False)
    check(not output.exists() and not output.is_symlink(), "fresh resolved fixture output")
    output.mkdir(mode=0o700)
    report_path = output / "report.json"
    report = {"schema": "heptakernel.hia-bitmap-time-eight-fixture.v1", "status": "STARTED",
              "planned_cases": PLANNED_CASES, "cases": [], "inputs": {}, "Popen_attempts": 0,
              "actual_subprocess_calls": 0, "actual_HIA_compiler_calls": 0,
              "actual_GCC_calls": 0, "actual_native_entries": 0, "actual_guest_entries": 0,
              "scope": "Eight-entry bitmap/time manifest with explicit provider closure, exact two-line bool/pure builder admission, full saved objects, typed metadata negative controls, and one CLI list plus intercepted seven-target dispatch. The scalar-three input is an immutable historical snapshot, not a lock on the later product scalar inventory. GNU Make and all child processes are forbidden in this fixture."}
    counters = {"intercepted_or_listing_CLI_entries": 0, "intercepted_build_calls": 0}
    def save():
        raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        check(len(raw) <= 1024 ** 2, "fixture report size")
        temporary = output / "report.json.pending"
        with temporary.open("xb") as stream:
            stream.write(raw)
        os.replace(temporary, report_path)
    original_popen = subprocess.Popen
    def forbidden_popen(*positional, **keywords):
        report["Popen_attempts"] += 1
        raise AssertionError("No subprocess is permitted in this data fixture")
    subprocess.Popen = forbidden_popen
    inputs, original_bytes = {}, {}
    current_case = None
    try:
        save()
        for name, path in paths.items():
            raw, record = read_regular(path)
            if name != "fixture":
                check(identity(raw) == EXPECTED_INPUTS[name], "frozen fixture input: " + name)
            inputs[name], original_bytes[name] = record, raw
        report["inputs"] = inputs
        save()
        spec = importlib.util.spec_from_file_location("hia_bitmap_time_fixture_builder", paths["builder"])
        check(spec is not None and spec.loader is not None, "builder import specification")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        core = json.loads(original_bytes["core_manifest"],
                          object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        supplemental = json.loads(original_bytes["supplemental_manifest"],
                                  object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        history = json.loads(original_bytes["scalar_history_manifest"],
                             object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        objects = {}
        for identifier in ALL_IDS:
            encoded = original_bytes["object_" + identifier]
            check(encoded.endswith(b"\n") and b"\n" not in encoded[:-1], "canonical object Base64 framing")
            raw = base64.b64decode(encoded[:-1], validate=True)
            check(base64.b64encode(raw) + b"\n" == encoded, "canonical object Base64")
            objects[identifier] = raw
        make_text = original_bytes["make_module"].decode("ascii")
        cases = define_cases(module, core, history, supplemental, objects, make_text,
                             paths, output, counters, original_bytes)
        check(len(cases) == PLANNED_CASES and len({name for name, _, _ in cases}) == PLANNED_CASES,
              "complete unique fixture case list")
        for name, function, expected in cases:
            current_case = name
            if expected is None:
                detail = function()
                row = {"name": name, "result": "EXPECTED_ACCEPTANCE"}
                if detail is not None:
                    row["detail"] = detail
            else:
                try:
                    function()
                except ValueError as exc:
                    check(expected in str(exc), "wrong refusal in " + name + ": " + str(exc))
                    row = {"name": name, "result": "EXPECTED_REJECTION",
                           "exception": "ValueError", "message": str(exc)}
                else:
                    raise AssertionError("Missing expected refusal: " + name)
            report["cases"].append(row)
            save()
        check(report["Popen_attempts"] == 0, "no attempted subprocess")
        check(counters == {"intercepted_or_listing_CLI_entries": 2, "intercepted_build_calls": 1},
              "exact list/dispatch counters")
        for name, path in paths.items():
            raw, record = read_regular(path)
            check(record == inputs[name] and raw == original_bytes[name], "fixture input post-identity")
        report.update(status="PASS", actual_cases=len(report["cases"]), all_inputs_unchanged=True,
                      accepted=sum(row["result"] == "EXPECTED_ACCEPTANCE" for row in report["cases"]),
                      rejected=sum(row["result"] == "EXPECTED_REJECTION" for row in report["cases"]))
    except BaseException as exc:
        report.update(status="FAIL", failed_case=current_case,
                      first_error={"type": type(exc).__name__, "message": str(exc)})
    finally:
        subprocess.Popen = original_popen
        report["entry_counters"] = counters
        report["actual_cases"] = len(report["cases"])
        save()
    print(json.dumps({"status": report["status"], "actual_cases": report["actual_cases"],
                      "Popen_attempts": report["Popen_attempts"], "actual_subprocess_calls": 0,
                      "actual_HIA_compiler_calls": 0, "report": str(report_path)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
