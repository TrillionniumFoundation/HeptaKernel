#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the two added scalar entries and their original saved objects without child processes."""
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
    "core_manifest": {
        "bytes": 16096,
        "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
        "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
    },
    "previous_manifest": {
        "bytes": 6841,
        "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
        "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
    },
    "scalar_manifest": {
        "bytes": 10761,
        "sha256": "543d6c36628a4ac6230c23c20d4ad57c8c9353b3c55f6ded8ae1aa83f08077f4",
        "git_blob": "ca558bd5143636bd7c59e7f44c3fc17b0a9f7c58"
    },
    "make_module": {
        "bytes": 1101,
        "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
        "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
    },
    "swab_object_base64": {
        "bytes": 3865,
        "sha256": "b6f483e6d74238f72d1d4568fa632c66024743c92ffe704993b174f15e277869",
        "git_blob": "f952301ae8adf82c74bf5379ec75af24051d5d6d"
    },
    "pow_object_base64": {
        "bytes": 2765,
        "sha256": "ae0a221471637d06d278d75c59e9a722db2e49a96965bf691dc66250ad49b208",
        "git_blob": "e126b2d97db29cf34cd1b5e96c9e57a3df38b319"
    },
    "generic_source": {
        "bytes": 4303,
        "sha256": "e76ee12a4178c4ae71a00db8f0efb87e9ed5ed7acb2b1094bc4c8f765729e326",
        "git_blob": "40d056270374ff1eadb3d8c08ffea7101d7bfa60"
    },
    "bitscan_source": {
        "bytes": 2118,
        "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
        "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
    },
    "reciprocal_source": {
        "bytes": 3094,
        "sha256": "315a6fd7aec1c5eb3f60984f8d0781c9dd133c2fddce21282016bdb4de4788ef",
        "git_blob": "43aa0429f075ca68dba7953ecfd77115db1875a3"
    },
    "swab_source": {
        "bytes": 2336,
        "sha256": "ff7223450417f5eea99623dabfc5ba1300858c8ce79e1aa8943ce9e792117933",
        "git_blob": "a6c5b1bd12e7e974c1662a1eccb4945381a6c4a7"
    },
    "pow_source": {
        "bytes": 1441,
        "sha256": "f4e23df62d809f18c897080d4c9362be6e842bcc7ece387c1ae051ea7ebaf43f",
        "git_blob": "a8eeb1594398c38d56df8b5bdb9f70d628c7002a"
    },
    "swab_abi": {
        "bytes": 5106,
        "sha256": "7a781064919d6500aa9419cdac1fad8d023598adaa6dd6034add81f7c8e08903",
        "git_blob": "ec3a8ef256eee1e8e36fe706a82071bddb63fe27"
    },
    "pow_abi": {
        "bytes": 5525,
        "sha256": "a2deb152bd0edcd853d667f84d641bebc9248dab53b94830015e4b913768006a",
        "git_blob": "ae66aa7b6a0ebb9c73195453c34fd932fcf7aa17"
    }
}
PLANNED_CASES = 12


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


def define_cases(module, core, previous, scalar, objects, make_text, paths, output, counters):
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
    def validate_inventory():
        module.validate_manifest(previous)
        module.validate_manifest(scalar)
        check([r["id"] for r in scalar["components"]] ==
              ["generic-qualified", "bit-scan", "reciprocal", "swab", "int-pow"],
              "exact five-entry inventory")
        check(previous["components"] == scalar["components"][:3],
              "whole original three rows preserved")
        check(all(not r.get("imports", []) and not r.get("expected_relocations", [])
                  for r in scalar["components"]), "all five remain ordinary zero-import objects")
        check(all(previous[k] == scalar[k] for k in
                  ("schema", "source_profile", "compiler", "metadata_profile")),
              "unchanged common manifest fields")
        return {"new_entries": ["swab", "int-pow"], "original_three_rows_unchanged": True}
    def preserve_primary():
        module.validate_manifest(core)
        check(len(core["components"]) == 10, "primary ten entries")
        check(module.MAX_COMPONENTS == 10 and module.MAX_MANIFEST_COMPONENTS == 64,
              "unchanged invocation and inventory limits")
        check(scalar["compiler"] == core["compiler"], "same pinned compiler")
        check(module.DEFAULT_MANIFEST == paths["core_manifest"], "CLI primary default unchanged")
        default = "HIA_LIBRARY_MANIFEST ?= compatibility/hia-library-components.json"
        check(make_text.splitlines().count(default) == 1, "one unchanged primary Make default")
        check(make_text.count('--manifest "$$HIA_LIBRARY_MANIFEST"') == 2,
              "unchanged quoted manifest forwarding")
        return {"primary_components": 10, "maximum_resolved": 10,
                "maximum_compiler_calls": 20, "Make_checked_as_source_only": True}
    def canonical_saved(identifier):
        row = next(r for r in scalar["components"] if r["id"] == identifier)
        raw = objects[identifier]
        metadata, profile = metadata_for(row)
        actual = module.canonical_object(raw, metadata, profile)
        for key, source in (("expected_object", identity(raw)),
                            ("expected_text", actual["text"]),
                            ("expected_metadata", actual["metadata"])):
            check(all(source[k] == row[key][k] for k in ("bytes", "sha256")),
                  "complete original object binding: " + identifier + ":" + key)
        check(actual["relocations"] == [], "no imports or relocations")
        return {"component": identifier, "object": identity(raw),
                "canonical": actual, "machine_code_executed": False}
    def cli_list():
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = module.main(["--manifest", str(paths["scalar_manifest"]), "--list"])
        counters["intercepted_or_listing_CLI_entries"] += 1
        check(result == 0, "CLI list return")
        listed = json.loads(stdout.getvalue(), object_pairs_hook=module.unique_object,
                            parse_constant=module.reject_constant)
        check([r["id"] for r in listed["components"]] ==
              ["generic-qualified", "bit-scan", "reciprocal", "swab", "int-pow"],
              "CLI exact supplemental inventory")
        return {"listed_components": 5, "compiler_calls": 0}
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
            check([r["id"] for r in selected] == ["swab", "int-pow"], "only two new components")
            check(args.components == "swab,int-pow" and args.output == str(destination),
                  "exact selected request preserved")
            seen.append({"selected": [r["id"] for r in selected],
                         "manifest_git_blob": identity(raw)["git_blob"]})
            return 0
        module.build = capture
        try:
            result = module.main(["--manifest", str(paths["scalar_manifest"]),
                                  "--components", "swab,int-pow",
                                  "--compiler", "/unused-in-memory-fixture-compiler",
                                  "--compiler-sha256", scalar["compiler"]["sha256"],
                                  "--output", str(destination)])
        finally:
            module.build = original_build
        counters["intercepted_or_listing_CLI_entries"] += 1
        check(result == 0 and len(seen) == 1, "one intercepted CLI dispatch")
        check(not destination.exists() and not destination.is_symlink(), "no build output created")
        return {"dispatch": seen[0], "actual_build_calls": 0, "planned_real_compiler_calls": 4}
    def changed_pow_parameter_type():
        row = next(r for r in scalar["components"] if r["id"] == "int-pow")
        metadata, profile = metadata_for(row)
        metadata["exports"]["int_pow"]["parameters"] = [1, 1]
        return module.canonical_object(objects["int-pow"], metadata, profile)

    positive("five-entry-inventory-preserves-original-three", validate_inventory)
    positive("select-only-swab-and-int-pow", lambda: selection(
        scalar, "swab,int-pow", ["swab", "int-pow"]))
    positive("supplemental-all-resolves-five-in-memory", lambda: selection(
        scalar, "all", ["generic-qualified", "bit-scan", "reciprocal", "swab", "int-pow"]))
    positive("primary-manifest-Make-and-caps-unchanged", preserve_primary)
    positive("canonical-whole-swab-object", lambda: canonical_saved("swab"))
    positive("canonical-whole-int-pow-object", lambda: canonical_saved("int-pow"))
    positive("CLI-list-five-without-build", cli_list)
    positive("CLI-select-two-new-entries-intercepted", cli_selected_dispatch)
    negative("reject-primary-name-in-supplemental", lambda: module.resolve_components(scalar, "crc32"),
             "Unknown component identifier")
    negative("reject-new-name-in-primary", lambda: module.resolve_components(core, "swab"),
             "Unknown component identifier")
    negative("reject-repeated-new-selector", lambda: module.resolve_components(scalar, "swab,swab"),
             "Select distinct explicit component identifiers")
    negative("reject-changed-pow-exponent-type", changed_pow_parameter_type,
             "complete canonical metadata")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--previous-manifest", required=True)
    parser.add_argument("--swab-object-base64", required=True)
    parser.add_argument("--pow-object-base64", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    repo = Path(args.repo).resolve(strict=True)
    paths = {"builder": repo / "tools/build_hia_libraries.py",
             "core_manifest": repo / "compatibility/hia-library-components.json",
             "scalar_manifest": repo / "compatibility/hia-scalar-library-components.json",
             "make_module": repo / "tools/hia_libraries.mk",
             "previous_manifest": Path(args.previous_manifest).resolve(strict=True),
             "swab_object_base64": Path(args.swab_object_base64).resolve(strict=True),
             "pow_object_base64": Path(args.pow_object_base64).resolve(strict=True),
             "generic_source": repo / "src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
             "bitscan_source": repo / "src/linux_bit_scan.hepta.in",
             "reciprocal_source": repo / "src/linux_reciprocal.hepta.in",
             "swab_source": repo / "src/linux_swab.hepta.in",
             "pow_source": repo / "src/linux_int_pow.hepta.in",
             "swab_abi": repo / "compatibility/linux-swab-abi.json",
             "pow_abi": repo / "compatibility/linux-int-pow-abi.json",
             "fixture": Path(__file__).resolve(strict=True)}
    output_request = Path(args.output)
    check(not output_request.exists() and not output_request.is_symlink(), "fresh fixture output")
    output = output_request.resolve(strict=False)
    check(not output.exists() and not output.is_symlink(), "fresh resolved fixture output")
    output.mkdir(mode=0o700)
    report_path = output / "report.json"
    report = {"schema": "heptakernel.hia-scalar-five-fixture.v1", "status": "STARTED",
              "planned_cases": PLANNED_CASES, "cases": [], "inputs": {}, "Popen_attempts": 0,
              "actual_subprocess_calls": 0, "actual_HIA_compiler_calls": 0,
              "actual_GCC_calls": 0, "actual_native_entries": 0, "actual_guest_entries": 0,
              "scope": "New five-entry supplemental inventory preserving all original three rows, with two complete saved SWAB/int_pow object checks, actual imported CLI list and one intercepted selected dispatch. The in-memory all-selector case launches nothing. Primary defaults are fixed source; GNU Make is not executed by this fixture."}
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
        previous = json.loads(original_bytes["previous_manifest"],
                              object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        objects = {}
        for identifier, key in (("swab", "swab_object_base64"),
                                ("int-pow", "pow_object_base64")):
            encoded = original_bytes[key]
            check(encoded.endswith(b"\n") and b"\n" not in encoded[:-1], "canonical object Base64 framing")
            raw = base64.b64decode(encoded[:-1], validate=True)
            check(base64.b64encode(raw) + b"\n" == encoded, "canonical object Base64")
            objects[identifier] = raw
        make_text = original_bytes["make_module"].decode("ascii")
        cases = define_cases(module, core, previous, scalar, objects, make_text, paths, output, counters)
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
