#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check an independent scalar manifest and Make forwarding without child processes."""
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
        "bytes": 33005,
        "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
        "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
    },
    "core_manifest": {
        "bytes": 16096,
        "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
        "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
    },
    "scalar_manifest": {
        "bytes": 2584,
        "sha256": "4aeb2dbfe9fef4558e7656bd3a06ebad4ed693ba0528632f7f071b7b4a790113",
        "git_blob": "63eb73eda9482971dfdf41d4fbb8ce8306006430"
    },
    "make_module": {
        "bytes": 1101,
        "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
        "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
    },
    "object_base64": {
        "bytes": 5689,
        "sha256": "e30e22b791d81959ee636a42fc92d4740d130023c8bb84fda94dc74f8125c0b2",
        "git_blob": "d9431ae485fbe390d0455149f264751cd1770c35"
    },
    "generic_source": {
        "bytes": 4303,
        "sha256": "e76ee12a4178c4ae71a00db8f0efb87e9ed5ed7acb2b1094bc4c8f765729e326",
        "git_blob": "40d056270374ff1eadb3d8c08ffea7101d7bfa60"
    }
}
PLANNED_CASES = 20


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


def define_cases(module, core, scalar, object_raw, make_text, paths, output, counters):
    cases = []
    def positive(name, function):
        cases.append((name, function, None))
    def negative(name, function, expected):
        cases.append((name, function, expected))
    def selection(data, requested, wanted):
        plan = module.resolve_components(data, requested)
        check(plan["resolved"] == wanted, "exact component resolution")
        check([r["id"] for r in module.select_components(data, requested)] == wanted,
              "public selector interface")
        return {"requested": plan["requested"], "resolved": plan["resolved"],
                "planned_HIA_compiler_calls": 2 * len(wanted)}
    def validate_scalar():
        module.validate_manifest(scalar)
        check([r["id"] for r in scalar["components"]] == ["generic-qualified"],
              "standalone scalar inventory contains exactly the qualified row")
        check(not scalar["components"][0].get("imports", []), "generic imports remain empty")
        return {"inventory": ["generic-qualified"], "overlay_or_merge": False}
    def validate_core():
        module.validate_manifest(core)
        check(len(core["components"]) == 10, "primary ten entries")
        check(module.MAX_COMPONENTS == 10 and module.MAX_MANIFEST_COMPONENTS == 64,
              "unchanged invocation and inventory limits")
        check(scalar["compiler"] == core["compiler"], "same pinned compiler")
        return {"primary_components": 10, "maximum_resolved": 10, "maximum_compiler_calls": 20}
    def make_default_source():
        line = "HIA_LIBRARY_MANIFEST ?= compatibility/hia-library-components.json"
        check(make_text.splitlines().count(line) == 1, "one explicit default manifest assignment")
        check(module.DEFAULT_MANIFEST == paths["core_manifest"], "CLI default matches Make default")
        check("HIA_LIBRARY_COMPONENTS ?= all\n" in make_text, "unchanged all default")
        return {"source_checked_default": "compatibility/hia-library-components.json",
                "GNU_Make_executed_in_fixture": False}
    def make_override_source():
        exported = "hia-libraries hia-library-list: export HIA_LIBRARY_MANIFEST := $(HIA_LIBRARY_MANIFEST)\n"
        check(make_text.count(exported) == 1, "both targets export the chosen manifest")
        quoted = '--manifest "$$HIA_LIBRARY_MANIFEST"'
        check(make_text.count(quoted) == 2, "both recipes forward one quoted variable")
        build_recipe = make_text.split("\nhia-libraries:\n", 1)[1].split("\nhia-library-list:\n", 1)[0]
        list_recipe = make_text.split("\nhia-library-list:\n", 1)[1]
        check(quoted in build_recipe and quoted + " --list" in list_recipe, "build/list source forwarding")
        check("hia-scalar-library-components.json" not in make_text, "supplement is opt-in, never the default")
        return {"source_checked_override_targets": ["hia-libraries", "hia-library-list"],
                "quoted_manifest_arguments": 2, "GNU_Make_executed_in_fixture": False}
    def cli_list(manifest_path, wanted):
        args = ["--list"] if manifest_path is None else ["--manifest", str(manifest_path), "--list"]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = module.main(args)
        counters["intercepted_or_listing_CLI_entries"] += 1
        check(result == 0, "CLI list return")
        listed = json.loads(stdout.getvalue(), object_pairs_hook=module.unique_object,
                            parse_constant=module.reject_constant)
        check([r["id"] for r in listed["components"]] == wanted, "CLI manifest list isolation")
        return {"listed": wanted, "compiler_calls": 0}
    def cli_selected_dispatch():
        destination = output / "never-started-build"
        check(not destination.exists() and not destination.is_symlink(), "dispatch destination absent")
        original_build = module.build
        seen = []
        def capture(args, manifest, raw, record, selected):
            counters["intercepted_build_calls"] += 1
            check(Path(args.manifest) == paths["scalar_manifest"], "explicit CLI manifest path")
            check(manifest == scalar and record["path"] == str(paths["scalar_manifest"]),
                  "complete explicit manifest loaded")
            check([r["id"] for r in selected] == ["generic-qualified"], "selected generic dispatch")
            check(args.components == "generic-qualified" and args.output == str(destination),
                  "selected output and root preserved")
            seen.append({"selected": [r["id"] for r in selected],
                         "manifest_git_blob": identity(raw)["git_blob"]})
            return 0
        module.build = capture
        try:
            result = module.main(["--manifest", str(paths["scalar_manifest"]),
                                  "--components", "generic-qualified",
                                  "--compiler", "/unused-in-memory-fixture-compiler",
                                  "--compiler-sha256", scalar["compiler"]["sha256"],
                                  "--output", str(destination)])
        finally:
            module.build = original_build
        counters["intercepted_or_listing_CLI_entries"] += 1
        check(result == 0 and len(seen) == 1, "one intercepted CLI dispatch")
        check(not destination.exists() and not destination.is_symlink(), "no build output created")
        return {"dispatch": seen[0], "actual_build_calls": 0, "planned_real_compiler_calls": 2}
    def canonical_generic():
        row = scalar["components"][0]
        metadata, profile = metadata_for(row)
        actual = module.canonical_object(object_raw, metadata, profile)
        for key, source in (("expected_object", identity(object_raw)),
                            ("expected_text", actual["text"]),
                            ("expected_metadata", actual["metadata"])):
            check(all(source[k] == row[key][k] for k in ("bytes", "sha256")),
                  "complete original generic object binding: " + key)
        check(actual["relocations"] == [], "no new imports or relocations")
        return {"object": identity(object_raw), "canonical": actual, "machine_code_executed": False}
    def mutate(change):
        value = copy.deepcopy(scalar)
        change(value)
        return module.validate_manifest(value)
    def excessive_closure():
        value = copy.deepcopy(scalar)
        prototype = value["components"][0]
        value["components"] = []
        for number in range(11):
            row = copy.deepcopy(prototype)
            row["id"] = "fixture-node-%02d" % number
            row["source"]["path"] = "src/fixture_scalar_%02d.hepta.in" % number
            row["exports"][0]["name"] = "native_fixture_scalar_%02d" % number
            value["components"].append(row)
        module.validate_manifest(value)
        return module.resolve_components(value, "all")

    positive("accept-independent-scalar-manifest", validate_scalar)
    positive("preserve-complete-primary-manifest-and-caps", validate_core)
    positive("resolve-supplement-all-to-one", lambda: selection(scalar, "all", ["generic-qualified"]))
    positive("resolve-explicit-qualified-generic", lambda: selection(scalar, "generic-qualified", ["generic-qualified"]))
    positive("resolve-primary-all-ten-in-memory", lambda: selection(core, "all", [r["id"] for r in core["components"]]))
    positive("check-Make-default-primary-source", make_default_source)
    positive("check-Make-explicit-quoted-forwarding-source", make_override_source)
    positive("CLI-default-list-primary-without-build", lambda: cli_list(None, [r["id"] for r in core["components"]]))
    positive("CLI-explicit-list-supplement-without-build", lambda: cli_list(paths["scalar_manifest"], ["generic-qualified"]))
    positive("CLI-explicit-selected-generic-intercepted", cli_selected_dispatch)
    positive("canonical-whole-qualified-generic-object", canonical_generic)
    negative("reject-empty-selection", lambda: module.resolve_components(scalar, ""),
             "Select all or comma-separated component identifiers")
    negative("reject-primary-name-in-supplement", lambda: module.resolve_components(scalar, "crc32"),
             "Unknown component identifier")
    negative("reject-duplicate-explicit-generic", lambda: module.resolve_components(scalar, "generic-qualified,generic-qualified"),
             "Select distinct explicit component identifiers")
    negative("reject-all-mixed-with-explicit-name", lambda: module.resolve_components(scalar, "all,generic-qualified"),
             "Unknown component identifier")
    negative("reject-extra-manifest-field", lambda: mutate(lambda v: v.update(unexpected=True)), "Manifest fields")
    negative("reject-source-parent-traversal", lambda: mutate(lambda v: v["components"][0]["source"].update(path="src/../escape.hepta.in")),
             "Source must be a contained src/ path")
    negative("reject-metadata-size-mismatch", lambda: mutate(lambda v: v["components"][0]["expected_metadata"].update(bytes=351)),
             "Metadata extent")
    negative("reject-changed-source-profile", lambda: mutate(lambda v: v.update(source_profile="other-profile")),
             "Ordinary library profile")
    negative("reject-eleven-component-closure", excessive_closure,
             "Resolved dependency closure exceeds ten components")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--object-base64", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    repo = Path(args.repo).resolve(strict=True)
    paths = {"builder": repo / "tools/build_hia_libraries.py",
             "core_manifest": repo / "compatibility/hia-library-components.json",
             "scalar_manifest": repo / "compatibility/hia-scalar-library-components.json",
             "make_module": repo / "tools/hia_libraries.mk",
             "object_base64": Path(args.object_base64).resolve(strict=True),
             "generic_source": repo / "src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
             "fixture": Path(__file__).resolve(strict=True)}
    output_request = Path(args.output)
    check(not output_request.exists() and not output_request.is_symlink(), "fresh fixture output")
    output = output_request.resolve(strict=False)
    check(not output.exists() and not output.is_symlink(), "fresh resolved fixture output")
    output.mkdir(mode=0o700)
    report_path = output / "report.json"
    report = {"schema": "heptakernel.hia-scalar-library-fixture.v1", "status": "STARTED",
              "planned_cases": PLANNED_CASES, "cases": [], "inputs": {}, "Popen_attempts": 0,
              "actual_subprocess_calls": 0, "actual_HIA_compiler_calls": 0,
              "actual_GCC_calls": 0, "actual_native_entries": 0, "actual_guest_entries": 0,
              "scope": "Manifest/resolution/canonical saved-object checks and actual imported CLI parsing with one intercepted build dispatch. Make forwarding is checked as source; GNU Make is not executed by this fixture."}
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
        spec = importlib.util.spec_from_file_location("hia_scalar_fixture_builder", paths["builder"])
        check(spec is not None and spec.loader is not None, "builder import specification")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        core = json.loads(original_bytes["core_manifest"],
                          object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        scalar = json.loads(original_bytes["scalar_manifest"],
                            object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        encoded = original_bytes["object_base64"]
        check(encoded.endswith(b"\n") and b"\n" not in encoded[:-1], "canonical object Base64 framing")
        object_raw = base64.b64decode(encoded[:-1], validate=True)
        check(base64.b64encode(object_raw) + b"\n" == encoded, "canonical object Base64")
        make_text = original_bytes["make_module"].decode("ascii")
        cases = define_cases(module, core, scalar, object_raw, make_text, paths, output, counters)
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
        check(counters == {"intercepted_or_listing_CLI_entries": 3, "intercepted_build_calls": 1},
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
