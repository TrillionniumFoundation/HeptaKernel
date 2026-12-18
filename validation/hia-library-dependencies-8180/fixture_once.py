#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise dependency and object-parser boundaries using in-memory data only."""
from pathlib import Path
import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import os
import stat
import struct
import subprocess

EXPECTED_INPUTS = {
    "builder": {
        "bytes": 33005,
        "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
        "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
    },
    "manifest": {
        "bytes": 16096,
        "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
        "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
    },
    "legacy_manifest": {
        "bytes": 13321,
        "sha256": "662ec5f3fc8a9ce381331ce5c000a04b7985c2fe34e4891b2b060e45d448c59d",
        "git_blob": "a69a294c10793c59bdd63e6cbf0e22ba8abe9053"
    },
    "objects": {
        "bytes": 22353,
        "sha256": "13a7f6511647cb0034bde521d0e2de823b054709b57de172cef97df97f2c38db",
        "git_blob": "43f605fbc4ae0b0d008b276a2aaf55f52aec9afd"
    }
}
PLANNED_CASES = 53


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


def component(manifest, identifier):
    return next(row for row in manifest["components"] if row["id"] == identifier)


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


def define_cases(module, manifest, legacy, objects):
    cases = []
    def positive(name, function):
        cases.append((name, function, None))
    def negative(name, function, expected):
        cases.append((name, function, expected))
    def mutate_manifest(change):
        def action():
            value = copy.deepcopy(manifest)
            change(value)
            module.validate_manifest(value)
        return action
    def manifest_failure(name, change, expected):
        negative(name, mutate_manifest(change), expected)
    def selection(requested, expected, data=None):
        value = manifest if data is None else data
        plan = module.resolve_components(value, requested)
        check(plan["resolved"] == expected, "exact dependency order")
        check([row["id"] for row in module.select_components(value, requested)] == expected,
              "legacy selector interface returns the resolved rows")
        check(len(expected) == len(set(expected)), "resolved providers are unique")
        return {"requested": plan["requested"], "resolved": plan["resolved"],
                "planned_compiler_calls": 2 * len(expected)}
    def legacy_contract():
        module.validate_manifest(legacy)
        check(legacy["schema"] == "heptakernel.hia-library-components.v1", "original v1 schema")
        check(manifest["components"][:9] == legacy["components"], "nine complete legacy rows")
        return {"unchanged_rows": 9, "legacy_zero_imports": True}
    def typed_counts():
        module.validate_manifest(manifest)
        ether = component(manifest, "ether-crc")
        values = []
        for imported in ether["imports"]:
            provider = component(manifest, imported["provider"])
            exported = next(x for x in provider["exports"] if x["name"] == imported["name"])
            check(imported["call_sites"] in (1, 2) and exported["call_sites"] == 0,
                  "consumer and provider call counts intentionally differ")
            check(module.abi_signature(imported, imported["contract"]) ==
                  module.abi_signature(exported, 1), "typed signatures match without call count")
            values.append({"name": imported["name"], "consumer": imported["call_sites"], "provider": 0})
        return values
    positive("accept-complete-v2-and-consumer-counts", typed_counts)
    positive("accept-v1-and-preserve-nine-whole-rows", legacy_contract)
    positive("resolve-ether-three-in-order", lambda: selection("ether-crc", ["crc32", "bitrev", "ether-crc"]))
    positive("deduplicate-explicit-shared-providers",
             lambda: selection("ether-crc,crc32,bitrev", ["crc32", "bitrev", "ether-crc"]))
    positive("preserve-root-order-with-dependency",
             lambda: selection("bitrev,ether-crc", ["bitrev", "crc32", "ether-crc"]))
    positive("resolve-two-provider-roots", lambda: selection("crc32,bitrev", ["crc32", "bitrev"]))
    positive("accept-ten-all-in-memory",
             lambda: selection("all", [row["id"] for row in manifest["components"]]))
    positive("legacy-explicit-order",
             lambda: selection("lcm,crc16", ["lcm", "crc16"], legacy))
    negative("reject-duplicate-explicit-root",
             lambda: module.resolve_components(manifest, "ether-crc,ether-crc"),
             "Select distinct explicit component identifiers")
    negative("reject-unknown-root", lambda: module.resolve_components(manifest, "absent"),
             "Unknown component identifier")
    negative("reject-empty-root", lambda: module.resolve_components(manifest, ""),
             "Select all or comma-separated component identifiers")
    negative("reject-empty-comma-member", lambda: module.resolve_components(manifest, "crc32,,bitrev"),
             "Unknown component identifier")
    manifest_failure("reject-missing-provider",
        lambda d: component(d, "ether-crc")["imports"][0].update(provider="absent"),
        "Missing dependency provider")
    manifest_failure("reject-wrong-provider-owner",
        lambda d: component(d, "ether-crc")["imports"][0].update(provider="bitrev"),
        "Provider does not export the requested symbol")
    manifest_failure("reject-parameter-mismatch",
        lambda d: component(d, "ether-crc")["imports"][0].update(parameters=[1, 6]),
        "Import/provider typed signature mismatch")
    manifest_failure("reject-result-mismatch",
        lambda d: component(d, "ether-crc")["imports"][0].update(result=1),
        "Import/provider typed signature mismatch")
    manifest_failure("reject-effects-mismatch",
        lambda d: component(d, "ether-crc")["imports"][0].update(effects=8),
        "Import/provider typed signature mismatch")
    manifest_failure("reject-contract-mismatch",
        lambda d: component(d, "ether-crc")["imports"][0].update(contract=2),
        "Import contract")
    manifest_failure("reject-duplicate-export-owner",
        lambda d: component(d, "gcd")["exports"][0].update(name="lcm"),
        "Duplicate exported symbol")
    manifest_failure("reject-duplicate-component",
        lambda d: component(d, "gcd").update(id="bitrev"),
        "Unique component identifier")
    manifest_failure("reject-duplicate-import-name",
        lambda d: component(d, "ether-crc")["imports"][1].update(name="native_linux_crc32_le"),
        "Duplicate component ABI symbol")
    manifest_failure("reject-only-one-dependency-field",
        lambda d: component(d, "ether-crc").pop("expected_relocations"),
        "Component fields")
    def claim_version1(data):
        data["schema"] = "heptakernel.hia-library-components.v1"
        data["metadata_profile"]["external_calls"] = 0
    manifest_failure("reject-imports-in-v1", claim_version1, "Component fields")
    manifest_failure("reject-unknown-relocation-import",
        lambda d: component(d, "ether-crc")["expected_relocations"][0].update({"import": "absent"}),
        "Relocation must target a declared import")
    manifest_failure("reject-PC32-in-manifest",
        lambda d: component(d, "ether-crc")["expected_relocations"][0].update(type=2),
        "Only PLT32 CALL relocations")
    manifest_failure("reject-wrong-addend-in-manifest",
        lambda d: component(d, "ether-crc")["expected_relocations"][0].update(addend=0),
        "Only PLT32 CALL relocations")
    manifest_failure("reject-outside-text-patch",
        lambda d: component(d, "ether-crc")["expected_relocations"][2].update(offset=417),
        "Ordered disjoint relocation patches")
    manifest_failure("reject-overlapping-patches",
        lambda d: component(d, "ether-crc")["expected_relocations"][1].update(offset=102),
        "Ordered disjoint relocation patches")
    manifest_failure("reject-missing-consumer-call",
        lambda d: component(d, "ether-crc")["expected_relocations"].pop(),
        "Import relocation count differs from consumer call_sites")
    manifest_failure("reject-metadata-record-extent",
        lambda d: component(d, "ether-crc")["expected_metadata"].update(bytes=1313),
        "Metadata extent")
    manifest_failure("reject-zero-import-call-count",
        lambda d: component(d, "ether-crc")["imports"][0].update(call_sites=0),
        "Positive bounded import call count")
    def attach_import(data, consumer_id, provider_id, name):
        row, provider = component(data, consumer_id), component(data, provider_id)
        exported = next(x for x in provider["exports"] if x["name"] == name)
        imported = copy.deepcopy(exported)
        imported.update(provider=provider_id, contract=1, call_sites=1)
        row["imports"] = [imported]
        row["expected_relocations"] = [{"offset": 1, "import": name, "type": 4, "addend": -4}]
        row["expected_metadata"]["bytes"] = 32 + 320 * (len(row["exports"]) + 1)
    def cycle(data):
        attach_import(data, "crc32", "bitrev", "native_linux_bitrev32")
        attach_import(data, "bitrev", "crc32", "native_linux_crc32_le")
    manifest_failure("reject-provider-cycle", cycle, "Dependency cycle")
    def unselected_cycle():
        value = copy.deepcopy(manifest)
        cycle(value)
        module.resolve_components(value, "gcd")
    negative("reject-unselected-cycle-before-selection", unselected_cycle, "Dependency cycle")
    def chain(length):
        value = copy.deepcopy(manifest)
        prototype = component(value, "gcd")
        rows = []
        for index in range(length):
            row = copy.deepcopy(prototype)
            row["id"] = "chain-" + str(index)
            row["source"]["path"] = "src/fixture_chain_" + str(index) + ".hepta.in"
            row["exports"][0]["name"] = "fixture_chain_" + str(index)
            if index:
                imported = copy.deepcopy(rows[index - 1]["exports"][0])
                imported.update(provider=rows[index - 1]["id"], contract=1, call_sites=1)
                row["imports"] = [imported]
                row["expected_relocations"] = [
                    {"offset": 1, "import": imported["name"], "type": 4, "addend": -4}]
                row["expected_metadata"]["bytes"] = 672
            rows.append(row)
        value["components"] = rows
        module.validate_manifest(value)
        return value
    positive("accept-single-root-ten-node-closure",
             lambda: selection("chain-9", ["chain-" + str(i) for i in range(10)], chain(10)))
    negative("reject-single-root-eleven-node-closure",
             lambda: module.resolve_components(chain(11), "chain-10"),
             "Resolved dependency closure exceeds ten components")
    negative("reject-eleven-all-closure", lambda: module.resolve_components(chain(11), "all"),
             "Resolved dependency closure exceeds ten components")
    negative("reject-duplicate-json-key",
             lambda: json.loads('{"key":1,"key":2}', object_pairs_hook=module.unique_object),
             "Duplicate JSON key")
    negative("reject-nonfinite-json",
             lambda: json.loads('{"key":NaN}', parse_constant=module.reject_constant),
             "Non-finite JSON constant")

    originals = {row["id"]: row for row in objects["objects"]}
    raw_objects = {}
    for name, saved in originals.items():
        raw = base64.b64decode(saved["base64"], validate=True)
        check(base64.b64encode(raw).decode() == saved["base64"], "canonical object base64")
        check(identity(raw) == saved["object"], "original fixture object identity")
        raw_objects[name] = raw
    def canonical_original(name):
        row = component(manifest, name)
        metadata, profile = metadata_for(row)
        raw = raw_objects[name]
        module.require_identity(raw, row["expected_object"], "fixture original object")
        actual = module.canonical_object(raw, metadata, profile, row.get("expected_relocations", []))
        saved = originals[name]["canonical"]
        for key in ("metadata", "text", "export_spans"):
            check(actual[key] == saved[key], "canonical result matches original saved data: " + key)
        check(actual["complete_relocations_checked"] is True, "complete relocation check")
        check(actual["import_call_counts"] ==
              ({"native_linux_crc32_le": 2, "native_linux_bitrev32": 1} if name == "ether-crc" else {}),
              "exact consumer tally")
        expected = [
            {"offset": 100, "import": "native_linux_crc32_le", "symbol_index": 4,
             "type": 4, "addend": -4, "patch_bytes": 4},
            {"offset": 126, "import": "native_linux_bitrev32", "symbol_index": 5,
             "type": 4, "addend": -4, "patch_bytes": 4},
            {"offset": 262, "import": "native_linux_crc32_le", "symbol_index": 4,
             "type": 4, "addend": -4, "patch_bytes": 4}] if name == "ether-crc" else []
        check(actual["relocations"] == expected, "full fixed relocation records")
        return {"object": identity(raw), "relocation_count": len(expected)}
    for name in ("crc32", "bitrev", "ether-crc"):
        positive("accept-original-canonical-" + name, lambda n=name: canonical_original(n))

    ether_raw = raw_objects["ether-crc"]
    headers_at = struct.unpack_from("<Q", ether_raw, 40)[0]
    symbol_at = struct.unpack_from("<Q", ether_raw, headers_at + 2 * 64 + 24)[0]
    relocation_at = struct.unpack_from("<Q", ether_raw, headers_at + 6 * 64 + 24)[0]
    metadata_at = struct.unpack_from("<Q", ether_raw, headers_at + 7 * 64 + 24)[0]
    def write_value(raw, offset, format_string, value):
        output = bytearray(raw)
        struct.pack_into(format_string, output, offset, value)
        return bytes(output)
    def canonical_failure(name, expected, byte_change=None, metadata_change=None, relocation_change=None):
        def action():
            row = component(manifest, "ether-crc")
            metadata, profile = metadata_for(row)
            relocations = copy.deepcopy(row["expected_relocations"])
            raw = ether_raw if byte_change is None else byte_change(ether_raw)
            if metadata_change is not None:
                metadata_change(metadata)
            if relocation_change is not None:
                relocation_change(relocations)
            module.canonical_object(raw, metadata, profile, relocations)
        negative(name, action, expected)
    canonical_failure("reject-ELF-relocation-offset", "Complete canonical relocations",
        byte_change=lambda raw: write_value(raw, relocation_at, "<Q", 101))
    canonical_failure("reject-ELF-relocation-symbol", "Complete canonical relocations",
        byte_change=lambda raw: write_value(raw, relocation_at + 8, "<Q", (5 << 32) | 4))
    canonical_failure("reject-ELF-relocation-PC32", "Complete canonical relocations",
        byte_change=lambda raw: write_value(raw, relocation_at + 8, "<Q", (4 << 32) | 2))
    canonical_failure("reject-ELF-relocation-addend", "Complete canonical relocations",
        byte_change=lambda raw: write_value(raw, relocation_at + 16, "<q", -3))
    canonical_failure("reject-ELF-non-CALL-opcode", "Canonical CALL opcode and zero displacement",
        byte_change=lambda raw: write_value(raw, 64 + 99, "<B", 0xe9))
    canonical_failure("reject-ELF-nonzero-displacement", "Canonical CALL opcode and zero displacement",
        byte_change=lambda raw: write_value(raw, 64 + 100, "<B", 1))
    canonical_failure("reject-ELF-undefined-import-value", "undefined import value",
        byte_change=lambda raw: write_value(raw, symbol_at + 4 * 24 + 8, "<Q", 1))
    canonical_failure("reject-ELF-typed-metadata-byte", "complete canonical metadata",
        byte_change=lambda raw: write_value(raw, metadata_at + 32 + 2 * 320 + 24, "<Q", 1))
    canonical_failure("reject-canonical-consumer-tally", "Canonical per-import relocation tally",
        metadata_change=lambda metadata: metadata["imports"]["native_linux_crc32_le"].update(call_sites=3))
    canonical_failure("reject-canonical-patch-overlap", "Canonical disjoint patch interval",
        relocation_change=lambda rows: rows[1].update(offset=102))
    canonical_failure("reject-canonical-patch-outside-text", "Canonical disjoint patch interval",
        relocation_change=lambda rows: rows[2].update(offset=417))
    canonical_failure("reject-canonical-record-count", "Canonical record counts",
        relocation_change=lambda rows: rows.pop())
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--legacy-manifest", required=True)
    parser.add_argument("--objects", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    repo = Path(args.repo).resolve(strict=True)
    paths = {"builder": repo / "tools/build_hia_libraries.py",
             "manifest": repo / "compatibility/hia-library-components.json",
             "legacy_manifest": Path(args.legacy_manifest).resolve(strict=True),
             "objects": Path(args.objects).resolve(strict=True),
             "fixture": Path(__file__).resolve(strict=True)}
    output_request = Path(args.output)
    check(not output_request.exists() and not output_request.is_symlink(), "fresh fixture output")
    output = output_request.resolve(strict=False)
    check(not output.exists() and not output.is_symlink(), "fresh resolved fixture output")
    output.mkdir(mode=0o700)
    report_path = output / "report.json"
    report = {"schema": "heptakernel.hia-library-dependency-fixture.v1", "status": "STARTED",
              "planned_cases": PLANNED_CASES, "cases": [], "inputs": {}, "Popen_attempts": 0,
              "actual_subprocess_calls": 0, "actual_HIA_compiler_calls": 0,
              "actual_GCC_calls": 0, "actual_native_entries": 0, "actual_guest_entries": 0,
              "scope": "Pure in-memory manifest/graph/object-parser controls; no machine code or child is executed."}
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
        spec = importlib.util.spec_from_file_location("hia_dependency_fixture_builder", paths["builder"])
        check(spec is not None and spec.loader is not None, "builder import specification")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        manifest = json.loads(original_bytes["manifest"],
                              object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        legacy = json.loads(original_bytes["legacy_manifest"],
                            object_pairs_hook=module.unique_object, parse_constant=module.reject_constant)
        objects = json.loads(original_bytes["objects"])
        check(module.MAX_COMPONENTS == 10, "fixed closure capacity")
        cases = define_cases(module, manifest, legacy, objects)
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
        report["actual_cases"] = len(report["cases"])
        save()
    print(json.dumps({"status": report["status"], "actual_cases": report["actual_cases"],
                      "Popen_attempts": report["Popen_attempts"], "actual_subprocess_calls": 0,
                      "actual_HIA_compiler_calls": 0, "report": str(report_path)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
