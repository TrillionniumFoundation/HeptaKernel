#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a separate 327-page retirement proposal from the exact original body."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions and unoptimized execution are required")

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "tests/fixtures/default_task_workspace_retirement_a441.hepta"
ORIGINAL_ABI = ROOT / "tests/fixtures/default_task_workspace_retirement_a441_abi.json"
SOURCE = ROOT / "src/directory_workspace327_retirement.hepta"
ABI = ROOT / "compatibility/directory-workspace327-retirement-abi.json"
PROVIDER = ROOT / "src/directory_workspace327_mapping.hepta"
PROVIDER_ABI = ROOT / "compatibility/directory-workspace327-mapping-abi.json"
PINS = {
    "tests/fixtures/default_task_workspace_retirement_a441.hepta":
        (31363, "5b95fc8ff2612325bb38ef5326920eda65f053fe6c15287d0b398383aa8d0c1b"),
    "tests/fixtures/default_task_workspace_retirement_a441_abi.json":
        (54345, "350e51cdf6c4ee1456181c3e8a0a18bbceaf32742bc3a183814c13eb32cfe7be"),
    "src/directory_workspace327_mapping.hepta":
        (29205, "1fc4791965143b5b531281d2cea977dc4b9234cb9053d1a9ff523e5f185cad1e"),
    "compatibility/directory-workspace327-mapping-abi.json":
        (28693, "b8c8d3bfd48c55ffc9f87b98993f720683e500b6e4e12bf23a7327bbb026b94c"),
}
OLD_EXPORTS = tuple("native_default_task_workspace_retirement_" + x
                    for x in ("check", "prepare", "validate"))
EXPORTS = tuple("native_directory_workspace327_retirement_" + x
                for x in ("check", "prepare", "validate"))
OLD_IMPORT = "native_default_task_workspace_mapping_check"
IMPORT = "native_directory_workspace327_mapping_check"
INPUT_MAGIC = int.from_bytes(b"HKD327I1", "little")
RECORD_MAGIC = int.from_bytes(b"HKD327R1", "little")
# The binding name and complete enclosing function qualify each literal edit.
# In particular, the 256-byte record header is NOT a 256-page count.
LITERALS = (
    ("wr_input_header", "wanted0", 3544425623663692616, INPUT_MAGIC),
    ("wr_candidate_expected", "high", 1824, 1895),
    ("wr_header_word", "value0", 3544425619368725320, RECORD_MAGIC),
    ("wr_header_word", "value15", 7471104, 7761920),
    ("wr_header_word", "value16", 1048576, 1339392),
    ("wr_header_word", "value18", 256, 327),
    ("wr_header_word", "value22", 1824, 1895),
    ("wr_materialize", "magic", 3544425619368725320, RECORD_MAGIC),
)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def identity(path):
    raw = path.read_bytes()
    return {"path": path.relative_to(ROOT).as_posix(), "bytes": len(raw),
            "sha256": sha(raw)}

def pinned_inputs():
    result = []
    for relative, (size, digest) in PINS.items():
        item = identity(ROOT / relative)
        require((item["bytes"], item["sha256"]) == (size, digest),
                "Pinned input differs: " + relative)
        result.append(item)
    return result

def functions(source):
    rows = list(re.finditer(r"(?ms)^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n", source))
    names = [row.group(1) for row in rows]
    declared = re.findall(r"(?m)^fn ([A-Za-z0-9_]+)\(", source)
    require(names == declared and len(names) == len(set(names)), "Function inventory")
    return {row.group(1): row.group(0) for row in rows}

def renames(original):
    names = functions(original)
    require(set(OLD_EXPORTS) <= names.keys(), "Original exports")
    private = set(names) - set(OLD_EXPORTS)
    require(all(name.startswith("wr_") for name in private), "Original private namespace")
    return {**dict(zip(OLD_EXPORTS, EXPORTS)),
            **{name: "d327r_" + name[3:] for name in sorted(private)},
            OLD_IMPORT: IMPORT}

def rename_tokens(source, mapping):
    pattern = r"\b(?:" + "|".join(re.escape(x) for x in sorted(mapping, key=len, reverse=True)) + r")\b"
    return re.sub(pattern, lambda m: mapping[m.group(0)], source)

def edit_literal(source, function, binding, before, after):
    body = functions(source).get(function)
    require(body is not None, "Literal function missing: " + function)
    old = f'  {binding}:u64 = const() {{"value":{before}}}\n'
    new = f'  {binding}:u64 = const() {{"value":{after}}}\n'
    require(body.count(old) == 1, "Literal binding differs: " + function + "." + binding)
    return source.replace(body, body.replace(old, new), 1)

def derive(original):
    raw = original.encode("utf-8")
    require((len(raw), sha(raw)) == PINS[ORIGINAL.relative_to(ROOT).as_posix()],
            "Original retirement source differs")
    generated = original
    for function, binding, old, new in LITERALS:
        generated = edit_literal(generated, function, binding, old, new)
    generated = rename_tokens(generated, renames(original))
    require(generated.splitlines()[:3] == [
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ",".join(EXPORTS) + ")",
        "import " + IMPORT + "(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)"
    ], "Derived profile/import/export header")
    names = functions(generated)
    calls = set(re.findall(r'\{"function":"([^"]+)"\}', generated))
    require(calls <= set(names) | {IMPORT} and IMPORT in calls, "Closed call graph")
    return generated

def inverse(generated, original):
    names = renames(original)
    restored = rename_tokens(generated, {v: k for k, v in names.items()})
    for function, binding, old, new in reversed(LITERALS):
        restored = edit_literal(restored, function, binding, new, old)
    require(restored == original, "Whole-source inverse differs")
    old_bodies, new_bodies = functions(original), functions(generated)
    require(len(old_bodies) == len(new_bodies), "Derived function count differs")
    return [{
        "original": name, "derived": names[name],
        "original_sha256": sha(body.encode()),
        "derived_sha256": sha(new_bodies[names[name]].encode()),
    } for name, body in old_bodies.items()]

def contract(original, generated):
    evidence = inverse(generated, original)
    changed = sorted({row[0] for row in LITERALS})
    return {
        "schema": "heptakernel.directory-workspace327-retirement-abi.v1",
        "source": SOURCE.relative_to(ROOT).as_posix(),
        "source_bytes": len(generated.encode()), "source_sha256": sha(generated.encode()),
        "profile": "hepta.hia.program.disjoint.v1",
        "result": "u64", "effects": 14, "contract": 1,
        "exports": [
            {"name": EXPORTS[0], "parameters": [6, 7], "root_bytes": [320320, 24576]},
            {"name": EXPORTS[1], "parameters": [6, 7, 7], "root_bytes": [320320, 369728, 24576]},
            {"name": EXPORTS[2], "parameters": [6, 6, 7], "root_bytes": [320320, 369728, 24576]},
        ],
        "imports": [{"name": IMPORT, "parameters": [6, 6, 7], "result": 1,
                     "effects": 14, "contract": 1, "call_sites": 1}],
        "input_layout": {"phase_header": [0, 64], "mapping_record": [64, 271168],
                         "current0": [271168, 295744], "current1": [295744, 320320]},
        "record_layout": {"header": [0, 256], "snapshot": [256, 320576],
                          "candidate0": [320576, 345152], "candidate1": [345152, 369728]},
        "input_magic": INPUT_MAGIC, "record_magic": RECORD_MAGIC, "version": 1,
        "geometry": {"page_bytes": 4096, "workspace_pages": 327,
                     "workspace": [0x620000, 0x767000], "workspace_bytes": 1339392,
                     "logical_owner_bytes": 1336192, "tail_padding_bytes": 3200,
                     "workspace_table_words": [1568, 1895], "guard_words": [1567, 1895],
                     "loader_alias_words": [1552, 1557], "tables_per_domain": 6,
                     "table_bytes": 24576, "table_words": 3072, "domains": 2},
        "phases": {"INITIAL_LOADING": 0, "RETIRED_UNMAPPED": 1, "RETIRED_MAPPED": 2},
        "prepare_and_validate_phase_pair": [1, 1],
        "ordinary_statuses": {"success": 0, "invalid": -22, "table_or_record_mismatch": -5,
                              "stale_snapshot": -11, "wrong_phase_scope": -95},
        "semantics": {
            "check_all_3072_words_per_domain": True,
            "absent_words_require_exact_zero": True,
            "present_words_allow_only_original_accessed_dirty_rules": True,
            "candidate_only_substitutes_327_workspace_words": True,
            "retain_all_other_current_words_including_ad_bits": True,
            "retired_loader_aliases_never_reintroduced": True,
            "refused_prepare_preserves_complete_record": True,
            "ramwork_retains_actual_import_effects_including_refusal": True,
            "complete_input_snapshot_required_for_validate": True,
            "workspace_payload_is_not_an_argument": True,
            "payload_and_tail_phase_state_never_zeroed_by_this_component": True,
        },
        "derivation": {
            "original_commit": "a441d2622c8bdc4dbcb205b586625e2907665c5a",
            "original_source": ORIGINAL.relative_to(ROOT).as_posix(),
            "original_source_sha256": sha(original.encode()),
            "complete_source_inverse": True, "function_count": len(evidence),
            "literal_edit_count": len(LITERALS), "functions_with_literal_edits": changed,
            "literal_edits": [{"function": fn, "binding": binding, "from": old, "to": new}
                              for fn, binding, old, new in LITERALS],
            "renames": renames(original), "functions": evidence,
            "bound_inputs": pinned_inputs(),
        },
        "runtime_requirements": [
            "Both actual CR3 roots and initial snapshots remain bound to admitted task owners.",
            "The original privileged alias-retirement entry completes for each active root before installation.",
            "Caller supplies fresh actual retired tables; these ordinary phase numbers do not authenticate hardware.",
            "The qualified 327-page activation entry rechecks the actual root and full before/candidate tables.",
            "Exclusive nonreentrant authority covers both roots, all input buffers and the full 1339392-byte workspace.",
            "Only initial successful claim zeroes the full workspace; later checks and leases preserve payload state.",
            "PIT/TLS authority and any new caller stack require their own complete source and executable binding.",
        ],
        "scope": {"source_derivation_only": True, "native_calls": 0, "guest_executions": 0,
                  "actual_alias_retirement": False, "actual_mapping_activation": False,
                  "exclusive_workspace_lease": False, "physical_ownership": False,
                  "default_runtime_adoption": False, "full_linux_acceptance": "HOLD"},
    }

def expected():
    pinned_inputs()
    original = ORIGINAL.read_text()
    generated = derive(original)
    return generated, contract(original, generated)

def verify_bytes(source, supplied_contract):
    generated, canonical = expected()
    require(source == generated, "Derived source differs")
    require(supplied_contract == canonical, "Derived ABI differs")
    inverse(source, ORIGINAL.read_text())
    return canonical

def check():
    return verify_bytes(SOURCE.read_text(), json.loads(ABI.read_text()))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        result = check()
    else:
        source, result = expected()
        SOURCE.parent.mkdir(parents=True, exist_ok=True)
        ABI.parent.mkdir(parents=True, exist_ok=True)
        SOURCE.write_text(source)
        ABI.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        check()
    print(json.dumps({"status": "PASS", "source": result["source"],
                      "source_bytes": result["source_bytes"],
                      "source_sha256": result["source_sha256"],
                      "functions": result["derivation"]["function_count"],
                      "literal_edits": result["derivation"]["literal_edit_count"],
                      "new_hia_compiler_processes": 0, "new_native_calls": 0,
                      "new_guest_executions": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
