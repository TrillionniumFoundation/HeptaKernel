#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package already completed data-only results; never invoke the parser/subjects."""
from pathlib import Path
import ast
import base64
import gzip
import hashlib
import io
import json
import os
import stat
import sys
import tarfile

ROOT = Path("/tmp/heptakernel-8180-linux-syscall-abi-01")
PREFIX = "validation/linux-all-architecture-syscall-source-inventory-8180"
BASE = "e6618ff0f99c3102bdedbb25ce98fbff52ae7cc2"
LINUX = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
OUT = ROOT / "package"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def serial(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def save(name, raw):
    p = OUT / name
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with p.open("xb") as f:
        f.write(raw)
    p.chmod(0o600)
    require(p.read_bytes() == raw, "whole saved metadata")
    return ident(raw)


def def_bodies(raw):
    text = raw.decode()
    all_lines = text.splitlines(keepends=True)
    return {node.name: "".join(all_lines[node.lineno-1:node.end_lineno]).encode()
            for node in ast.parse(text).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def relation(old_path, new_path, expected_names, label):
    before = (ROOT / old_path).read_bytes(); after = (ROOT / new_path).read_bytes()
    old, new = def_bodies(before), def_bodies(after)
    require(set(old) == set(new), "same data parser definitions")
    changed = [name for name in old if old[name] != new[name]]
    require(changed == expected_names, "exact changed definition names")
    forward, reverse, patches = before, after, []
    for name in changed:
        a, b = old[name], new[name]
        require(forward.count(a) == 1 and reverse.count(b) == 1, "unique whole context")
        forward = forward.replace(a, b, 1); reverse = reverse.replace(b, a, 1)
        patches.append({"name": name, "before": a.decode(), "after": b.decode(),
                        "before_identity": ident(a), "after_identity": ident(b)})
    require(forward == after and reverse == before, "complete forward and inverse bytes")
    return {"label": label, "before": ident(before), "after": ident(after),
            "complete_contexts": patches, "whole_forward_and_inverse": True,
            "unchanged_definitions": [name for name in old if name not in changed]}


require(not OUT.exists(), "fresh packaging directory")
OUT.mkdir(mode=0o700)
report = json.loads((ROOT / "output-03/report.json").read_bytes())
oracle = json.loads((ROOT / "oracle-01.report.json").read_bytes())
require(oracle["status"] == "PASS" and oracle["control_count"] == 46, "saved finite data check passed")
parser = ident((ROOT / "source/linux_syscall_abi_inventory.py").read_bytes())
method = ident((ROOT / "source/check_linux_syscall_abi_inventory_data.py").read_bytes())
bundle_raw = (ROOT / "sources-stage.json").read_bytes()
bundle_gzip = (ROOT / "sources.json.gz").read_bytes()
require(gzip.decompress(bundle_gzip) == bundle_raw, "source transport complete CRC/EOF/raw equality")
bundle_b64 = base64.b64encode(bundle_gzip) + b"\n"
save("sources.json.gz.b64", bundle_b64)
bundle = json.loads(bundle_raw)
source_paths = {r["path"]: bundle["blobs"][r["oid"]].encode() for r in bundle["entries"]}
require(len(source_paths) == 252 and len(bundle["blobs"]) == 228, "fixed complete source bundle")

# The original raw outputs stay in place. Only their complete deterministic
# compressed representation is added; no expanded TAR is persisted.
inventory = []
for path in sorted((ROOT / "output-03").iterdir()):
    info = path.lstat(); raw = path.read_bytes()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, "ordinary original data member")
    inventory.append({"path": path.name, "mode": 0o600, **ident(raw)})
stream = io.BytesIO()
with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
    with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
        for row in inventory:
            raw = (ROOT / "output-03" / row["path"]).read_bytes()
            member = tarfile.TarInfo(row["path"])
            member.size = len(raw); member.mode = row["mode"]
            member.uid = member.gid = member.mtime = 0
            member.uname = member.gname = ""
            tar.addfile(member, io.BytesIO(raw))
packed = stream.getvalue()
expanded = gzip.decompress(packed)
require(len(packed) < 16 * 1024 * 1024 and len(expanded) < 64 * 1024 * 1024, "bounded data archive")
observed = []
with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as tar:
    for member in tar:
        require(member.isfile() and member.uid == member.gid == member.mtime == 0 and not member.uname and not member.gname, "exact ordinary USTAR member")
        raw = tar.extractfile(member).read()
        observed.append({"path": member.name, "mode": member.mode, **ident(raw)})
require(observed == inventory, "all original data members complete hash/mode/order equality")
require(len(inventory) == 10, "all ten raw result files retained")
archive_b64 = base64.b64encode(packed) + b"\n"
save("complete-data.tar.gz.b64", archive_b64)
archive_identity = ident(packed)
archive_descriptor = {
    "schema": "heptakernel.linux-syscall-abi-complete-data-custody.v1",
    "status": "COMPLETE_SAVED_DATA_BYTES_VERIFIED",
    "compressed": archive_identity, "uncompressed_tar": ident(expanded),
    "canonical_base64": ident(archive_b64), "members": inventory,
    "member_count": len(inventory), "complete_member_payload_bytes": sum(r["bytes"] for r in inventory),
    "gzip_complete_eof_crc_isize_checked": True, "all_member_paths_modes_bytes_checked": True,
    "original_result": ident((ROOT / "output-03/report.json").read_bytes()),
    "parser": parser, "oracle": ident((ROOT / "oracle-01.report.json").read_bytes()),
    "subjects_executed_by_packager": 0,
}
save("complete-data-custody.json", serial(archive_descriptor))
save("sources-transport.json", serial({
    "schema": "heptakernel.linux-syscall-abi-source-transport.v1", "linux_commit": LINUX,
    "linux_root_tree": bundle["linux_root_tree"], "compressed": ident(bundle_gzip),
    "raw_json": ident(bundle_raw), "canonical_base64": ident(bundle_b64),
    "entries": 252, "unique_git_blobs": 228, "unique_source_bytes": report["unique_source_bytes"],
    "encoding": "one canonical base64 line plus LF; decode to complete gzip; raw JSON contains full UTF-8 bytes for every selected original blob",
    "all_git_blob_hashes_verified_against_prior_qualified_path_ledger": True,
}))

# Original failed candidates and actual error streams are kept unchanged.
relations = [
    relation("history/parser-before-target-rules.py", "history/parser-before-tag-order.py", ["assignment_lines"], "admit original Make target-specific assignment colon"),
    relation("history/parser-before-tag-order.py", "source/linux_syscall_abi_inventory.py", ["parse_table", "project"], "check order per ABI tag, then strict order after profile selection"),
]
bad = (ROOT / "history/resolver-extra-lf.py").read_bytes()
good = (ROOT / "source/linux_inventory_symlinks.py").read_bytes()
require(bad == good + b"\n" and ident(good)["git_blob"] == "bed9c50ca41692958aafe12b395affdd3e455e97", "exact historical materialization extra LF")
save("source-relation.json", serial({
    "schema": "heptakernel.linux-syscall-abi-parser-source-relation.v1",
    "candidate": parser, "implementation": "new separate data parser; existing inventory/projectors are unchanged",
    "unchanged_imported_resolver": {"path": "tools/linux_inventory_symlinks.py", **ident(good)},
    "parser_history": relations,
    "resolver_materialization_correction": {"before": ident(bad), "after": ident(good),
        "before_complete_text": bad.decode(), "after_complete_text": good.decode(),
        "difference": "remove exactly one trailing LF to recover the original helper bytes; no helper function changes"},
    "oracle": method, "linux_sources_changed": False, "compiler_or_subject_changed": False,
}))

references = json.loads((ROOT / "input-identities.json").read_bytes())
for row in references:
    require(ident((ROOT / "inputs" / row["path"]).read_bytes()) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "complete existing evidence reference")
references.append({"path": "tools/linux_inventory_symlinks.py", **ident(good)})
save("referenced-evidence.json", serial({
    "schema": "heptakernel.linux-syscall-abi-prior-evidence.v1", "repository": "TrillionniumFoundation/HeptaKernel",
    "source_checkpoint": BASE, "fixed_references": references,
    "tracked_leaves": 96081, "qualified_git_trees_including_root": 6285,
    "previous_kconfig_unique_sources": 1938, "those_inventories_rerun": False,
    "existing_projector_counts": {"x86_64": 386, "x32_effective": 375, "i386": 462},
    "new_complete_linux_sources": {"source_manifest": ident((ROOT / "output-03/source-manifest.json").read_bytes()),
        "transport": ident(bundle_gzip), "paths": 252, "unique_blobs": 228},
}))
save("contract.json", serial({
    "schema": "heptakernel.linux-all-architecture-syscall-source-contract.v1",
    "status": "SAVED_SOURCE_DATA_PARSED_AND_INDEPENDENTLY_CHECKED",
    "linux_commit": LINUX, "linux_root_tree": bundle["linux_root_tree"],
    "parser": parser, "oracle_source": method, "original_resolver": ident(good),
    "source_scope": {"all_architecture_directories": 21, "complete_syscall_table_paths": 32,
        "kernel_table_or_alias_paths": 18, "tools_table_or_alias_paths": 14,
        "source_profiles": 34, "selected_source_paths": 252,
        "selection": "all basename syscall*.tbl leaves; architecture root/tool/syscall Makefiles, asm/UAPI Kbuild, unistd/syscall/compat/bitsperlong headers, and explicit generator/ABI/dispatch support sources; exact selector is executable in parser.selected"},
    "semantics": {
        "table_rows": "Every nonblank/noncomment physical line is retained with complete fields, raw bytes, original source identity and line/byte positions.",
        "projection": "Select original declared ABI tags in source order, then reject number/name collisions; preserve both native and compat handlers. Encode declared MIPS/ARM offsets and x32 flag.",
        "x32": "339 common rows plus 36 x32-specific rows, encoded with 0x40000000; never a 36-row-only effective ABI.",
        "generator_scope": "Data interpretation of finite original selectors, not shell/Make execution. Final generated text, macro prefix aliases and C dispatch expansions are not claimed.",
        "conditions": "Header conditional histories and Make rules remain unevaluated source declarations.",
        "alpha": "alpha/32 is the original unistd_32.h filename; its original __BITS_PER_LONG is 64.",
        "loongarch": "Both declared generated header routes are inventoried; their presence is not active 32-bit kernel ABI qualification.",
        "um": "Numbering is inherited from x86 native 32/64 selectors; raw UML sys_ni_syscall overrides remain in complete support sources and are not silently reported as final handlers.",
        "mirrors": "Tools/perf source copies are separately parsed and diffed; kernel sources are authoritative for profile numbering.",
    },
    "actual_validation": {"parser_attempts": 3, "failed_attempts_retained": 2, "successful_attempt": "parse-03",
        "independent_data_oracle_attempts": 1, "independent_oracle_status": "PASS", "finite_controls": 46,
        "negative_controls": 34, "positive_controls": 12,
        "full_table_rows": 14053, "full_effective_rows": 13453, "declarations": 2299, "build_rules": 245},
    "resource_scope": {"original_tree_xz_bytes": 2746644, "source_bundle_gzip_bytes": len(bundle_gzip),
        "individual_file_cap": 64 * 1024 * 1024, "parser_materialized_data_budget": 128 * 1024 * 1024,
        "oracle_time_limit_seconds": 60, "oracle_address_space_limit_bytes": 512 * 1024 * 1024,
        "actual_whole_task_physical_accounting": "physical-budget.json includes all files already present under the exclusive task directory, the real interpreter, and a bounded reserve for final metadata"},
    "open_obligations": [
        "Evaluate real architecture/configuration conditions and ABI activation where later tasks require it.",
        "Expand generated-header aliases/prefixes and C wrapper/dispatch selection before claiming final callable syscall entry points.",
        "Qualify parameter/structure layouts, calling convention, register widths, errors and semantic behavior independently.",
        "Complete remaining exported-UAPI/driver/macro/Kconfig-semantic and implementation coverage gates using their original definitions.",
    ],
    "inventory_complete": False, "full_rewrite_complete": False,
    "subject_executions": 0, "HIA_compiler_executions": 0, "native_executions": 0, "guest_executions": 0,
    "new_tree_enumerations": 0, "tree_reconstructions": 0, "Kconfig_reexecutions": 0, "ref_updates": 0,
}))

profiles = json.loads((ROOT / "output-03/profiles.json").read_bytes())
profile_table = "\n".join("| `" + p["id"] + "` | " + (", ".join(p["abi_tags"]) if p["abi_tags"] is not None else "all original tags") + " | " + str(p["number_addend"]) + " | " + (hex(p["number_or_mask"]) if p["number_or_mask"] else "0") + " | " + str(p["rows"]) + " |" for p in profiles)
readme = f'''# Pinned Linux syscall source inventory

This package closes the table-source and declared numbering-profile data gap for Linux `{LINUX}`. It contains every syscall table leaf from the previously qualified complete path ledger, the original table-link bytes, complete selected ABI/build sources, and a reusable parser with an independent saved-data oracle. It does not qualify active kernel ABIs, syscall implementations or runtime behavior.

## Evidence reused and the gap addressed

The existing inventory already qualified 96,081 tracked leaves and 6,285 Git trees including the root. Its 1,938 unique Kconfig sources had separate lexical inventory evidence. This task reads the exact saved `tracked-tree.ls-tree.z.xz`; it performs no new Git tree enumeration/reconstruction and does not run Kconfig again. Complete existing evidence identities are in `referenced-evidence.json` at HeptaKernel checkpoint `{BASE}`.

The older table predicate selected `scripts/syscall.tbl` and paths containing `/syscalls/`. That predicate missed `arch/arm/tools/syscall.tbl`, `arch/arm64/tools/syscall_32.tbl`, and the `arch/arm64/tools/syscall_64.tbl` link. Existing x86 projectors already distinguished common rows from x32-specific rows, but there was no complete all-architecture profile projection with the architecture Make/Kbuild selectors and numbering offsets. This package adds those data products without changing the old reports or coverage gates.

The complete selection has **252 source paths / 228 distinct Git blobs / 958,548 unique source bytes**, covering all 21 architecture directories. There are **32 table or table-link paths**: 18 kernel numbering paths (17 architecture paths plus `scripts/syscall.tbl`) and 14 tools mirrors. Both original ARM64 links resolve inside the fixed Git tree. Their raw link strings and hop/target identities remain in `table-resolutions.jsonl`.

## Numbering profiles

The table ledger retains **14,053 source rows**, including mirrored copies and table-link routes. The **34 declared source profiles** retain **13,453 selected rows**, including common rows repeated for the profiles that inherit them. These totals are source records, not counts of distinct implemented syscalls. Every actual kernel table row is represented by at least one profile.

| Source profile | Selected tags | Addend | Flag | Rows |
| --- | --- | ---: | ---: | ---: |
{profile_table}

Each profile carries complete original rule witnesses with source hash, raw bytes and line/byte positions. Each effective row retains its original native and compat columns, absence of a declared handler, `noreturn` annotation, source number and encoded number. Gaps are recorded separately rather than turned into invented original table rows.

The x32 profile is **339 common + 36 specific = 375 rows** with flag `0x40000000`. MIPS o32/n64/n32 add 4000/5000/6000. ARM EABI and OABI select common plus their personality, with the latter adding `0x900000`. PowerPC's SPU projection selects common plus spu and excludes the nospu set. Generic-table architecture additions are taken from each original `Makefile.syscalls`.

Profile labels follow original generated-header names. In particular, `alpha/32` names `unistd_32.h`; the original Alpha `__BITS_PER_LONG` is 64. LoongArch's declared 32/64 header-generation routes do not prove that every route is an active kernel ABI. UML delegates numbering to x86 native 32/64 headers, while its raw support sources override several hardware-only handlers to `sys_ni_syscall`. The row ledger does not claim that the unexpanded table handler is the final UML dispatch target.

## Mirrors and conditional ABI sources

The Alpha, ARM64 32-bit and PA-RISC perf copies differ from their kernel sources. Alpha and ARM64 32-bit each omit ten later rows. PA-RISC also carries `_llseek` under `common` where the kernel table uses `32`; its complete asymmetric row differences are retained. All fourteen tools mirrors have full comparisons in `mirror-comparisons.json`. They are never substituted for kernel numbering sources.

The complete source bundle retains generator scripts, architecture and syscall Makefiles, Kbuild declarations, unistd/syscall/compat/bitsperlong headers and selected dispatch support. The output contains **2,299 header declarations** and **245 relevant Make/Kbuild rules** with original byte slices. Conditional stacks and include references are preserved as unevaluated source text. Private ARM numbers, header aliases and macro-generated constants are visible in that ledger, not silently folded into generated table rows.

This is not a transitive C include closure or a C preprocessor. Generated aliases/prefixes, complete wrapper expansions, structure layouts, register conventions, actual configuration activation and syscall semantic behavior remain separate obligations. `inventory_complete` and `full_rewrite_complete` stay false; the original 17 Linux gates are unchanged.

## Actual data checks and preserved failures

The parser's successful third data run exited 0 in 3.420716196 seconds. The first run rejected a locally materialized resolver with one extra trailing LF before it processed source data. That exact faulty copy is retained; the runtime dependency now equals the original resolver byte for byte. A target-specific Make assignment colon was admitted in one complete-function correction. The second run rejected the generic table because the initial parser incorrectly required all ABI tags to be globally ordered together. Original source groups have their own ordered architecture-specific entries. The correction checks order per tag, and then enforces strict number order and collision checks after selecting one profile. Complete forward/inverse function contexts and both failure streams are preserved in `source-relation.json` and `history/`.

The independent oracle exited 0 in 1.689816034 seconds. It reconstructed every original row and complete effective row from raw source bytes plus an authored 34-profile reference table, without calling the candidate parsing/projection functions for its positive comparison. It also checked every selector witness, all declaration byte slices, both links, all mirror differences and complete kernel-row coverage. Its **46 finite controls (34 rejected mutations and 12 admitted edge cases) passed**. Controls include x32 common-row omission, selected number/name collisions, cross-tag number reuse, malformed/truncated declarations, source/mode/full-byte changes and repository-link escape/cycle cases. The rejection controls call ordinary data functions only.

No HIA compiler, native kernel/provider, guest, Linux generator script or Kconfig evaluator ran. `oracle-01.tool-response.json` is the actual complete executor response. The three parser execution records were produced by their data-run supervisors; they are not presented as raw GitHub Actions logs or kernel execution receipts.

## Reuse the parser

The repo entry point is `tools/linux_syscall_abi_inventory.py`; its only local imported helper is unchanged `tools/linux_inventory_symlinks.py` (`bed9c50ca41692958aafe12b395affdd3e455e97`). Decode the one-line canonical `sources.json.gz.b64` into a task-local gzip file, keeping the original transport as evidence. The full input JSON contains every original selected source byte and is checked against the old saved path ledger.

```sh
python3 -I -S -B tools/linux_syscall_abi_inventory.py \\
  --sources /tmp/syscall-source-data/sources.json.gz \\
  --tree validation/linux-source-inventory-20261207/tracked-tree.ls-tree.z.xz \\
  --out /tmp/syscall-source-data/fresh-results
```

The output path must be fresh. The parser rejects any missing/extra selected source path, changed original blob or altered fixed tree. It retains exact provenance and fails on unsupported selector forms. The saved run used Python 3.13.5; no host compiler or Linux build environment is required. The standalone oracle's `--root` accepts the documented data-run layout; its finite invocation method and all source inputs are preserved for review.

`complete-data.tar.gz.b64` contains all ten original output files, including the large full `table-rows.jsonl` and `effective-rows.jsonl`. `complete-data-custody.json` records every member identity and mode. The whole gzip was read through EOF and its complete expanded TAR was independently matched against all ten originals. `sources-transport.json` similarly binds the full 252-path original-source bundle. Existing large path/tree archives are referenced in place rather than republished or re-enumerated.
'''
save("README.md", readme.encode())

save("data-layout.json", serial({
    "schema": "heptakernel.linux-syscall-abi-data-layout.v1", "task_root_used": str(ROOT),
    "reusable_parser": {"path": "tools/linux_syscall_abi_inventory.py", **parser},
    "unchanged_helper": {"path": "tools/linux_inventory_symlinks.py", **ident(good)},
    "source_gzip": {"path": "sources.json.gz", **ident(bundle_gzip), "from": "sources.json.gz.b64"},
    "source_raw_json": {"path": "sources-stage.json", **ident(bundle_raw)},
    "old_tree": next(row for row in references if row["path"].endswith("tracked-tree.ls-tree.z.xz")),
    "saved_output_directory": "output-03", "complete_original_outputs": inventory,
    "oracle_module_locations_under_root": ["source/linux_syscall_abi_inventory.py", "source/linux_inventory_symlinks.py"],
    "oracle_cli": ["python3", "-I", "-S", "-B", "tools/check_linux_syscall_abi_inventory_data.py", "--root", "<materialized-data-root>", "--output", "<fresh-report>"],
    "large_old_inventory_republication": False,
}))

# The new package contains compressed full data and convenient small manifests;
# the two large row ledgers are present only in the complete data archive.
items = []

def add(local, repository_path):
    path = ROOT / local
    raw = path.read_bytes()
    items.append({"path": repository_path, "mode": "100644", "type": "blob", "sha": ident(raw)["git_blob"],
                  **ident(raw), "local_path": str(path)})

add("source/linux_syscall_abi_inventory.py", "tools/linux_syscall_abi_inventory.py")
add("source/check_linux_syscall_abi_inventory_data.py", "tools/check_linux_syscall_abi_inventory_data.py")
add("source/run_data_oracle_once.py", PREFIX + "/method/run_data_oracle_once.py")
add("source/seal_linux_syscall_inventory_data.py", PREFIX + "/method/seal_linux_syscall_inventory_data.py")
for name in ["sources.json.gz.b64", "sources-transport.json", "complete-data.tar.gz.b64", "complete-data-custody.json",
             "source-relation.json", "referenced-evidence.json", "contract.json", "README.md", "data-layout.json"]:
    add("package/" + name, PREFIX + "/" + name)
for name in ["source-manifest.json", "table-resolutions.jsonl", "profiles.json", "mirror-comparisons.json", "architecture-source-map.json", "report.json"]:
    add("output-03/" + name, PREFIX + "/" + name)
for label in ("parse-01", "parse-02", "parse-03"):
    for suffix in ("stdout", "stderr", "execution.json"):
        add(label + "." + suffix, PREFIX + "/executions/" + label + "." + suffix)
for suffix in ("report.json", "stdout", "stderr", "execution.json", "tool-request.json", "tool-response.json"):
    add("oracle-01." + suffix, PREFIX + "/oracle/oracle-01." + suffix)
for name in ("parser-before-target-rules.py", "parser-before-tag-order.py", "resolver-extra-lf.py"):
    add("history/" + name, PREFIX + "/history/" + name)
save("package-items-before-budget.json", serial(items))
print(json.dumps({"materials_before_budget_manifest": len(items), "bytes": sum(x["bytes"] for x in items),
                  "archive": archive_identity, "archive_members": len(inventory),
                  "complete_original_payload_bytes": sum(r["bytes"] for r in inventory),
                  "source_gzip": ident(bundle_gzip), "parser": parser, "oracle": method}, sort_keys=True))
