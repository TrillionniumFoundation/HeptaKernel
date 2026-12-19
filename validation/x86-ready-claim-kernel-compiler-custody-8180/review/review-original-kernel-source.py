#!/usr/bin/env python3
"""Read-only source/provenance review; never import or execute project code.

The only writes are full data copies and fresh JSON evidence beneath this
review's exclusive publication directory. This file does not generate a
compiler source, instantiate any old project class, or invoke any subject.
"""
from pathlib import Path
import ast
import hashlib
import json
import os
import re

ROOT = Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-old-compiler-custody-k-01")
DESC = json.loads((ROOT / "input-descriptors.json").read_text())
OUT = ROOT / "publication" / DESC["prefix"]
OLD = Path("/workspace/scratch/8180d1087e74/source-review-02/root-compiler-restore-01/restored/ordinary")

def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}

def read(path, limit=4 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if before.st_size > limit:
            raise ValueError("bounded input size")
        chunks = []
        left = before.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        data = b"".join(chunks)
        after = os.fstat(fd)
        if (len(data) != before.st_size or
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("input changed")
        return data
    finally:
        os.close(fd)

def fresh(relative, data):
    path = OUT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short data write")
            view = view[n:]
    finally:
        os.close(fd)
    if read(path) != data:
        raise ValueError("saved bytes changed")
    return identity(data)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()

# apply_patch terminates added text lines. Restore the exact API text captured
# from the connector when it originally had no terminal LF. This is staging,
# and the manifest below hashes the final exact bytes.
for rel in DESC["strip_added_lf"]:
    path = OUT / rel
    data = read(path)
    if not data.endswith(b"\n"):
        raise ValueError("unexpected staging line ending")
    path.write_bytes(data[:-1])

ordinary = [
    ("authoring-source.txt", "candidate/authoring-source.txt",
     "834634b9b6b07982aac32a084620ca3c4ba36b6b"),
    ("authoring-report.json", "candidate/authoring-report.json",
     "383aa385ef98bcd06564083b418a094ecc16e384"),
    ("bootstrap-report.json", "report.json",
     "8a68197413aa12d3412e3557c551a394bc571b14"),
    ("candidate-self.hepta", "candidate/candidate-self.hepta",
     "42588682de85491bb1e948bd8ed39ac86e0b050b"),
    ("link-views-toolchain-lock.json", "inputs/compatibility/hia-link-views-toolchain-lock.json",
     "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"),
]
local_inputs = []
for filename, origin, expected in ordinary:
    data = read(OLD / origin)
    ident = identity(data)
    if ident["git_blob"] != expected:
        raise ValueError("current ordinary input identity")
    relative = "inputs/current-ordinary/" + filename
    fresh(relative, data)
    local_inputs.append({"relative": relative, "origin": origin, **ident})
compiler_raw = read(OLD / "compiler-rebuilt-2")
compiler_identity = identity(compiler_raw)
if compiler_identity != {
    "bytes": 810457,
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f",
}:
    raise ValueError("current ordinary compiler read-only whole identity")

snapshots = {}
source_rows = []
for row in DESC["sources"]:
    data = read(OUT / row["relative"])
    ident = identity(data)
    if ident["git_blob"] != row["expected_git_blob"] or ident["bytes"] != row["expected_bytes"]:
        raise ValueError("upstream whole source identity " + row["path"])
    snapshots[row["path"]] = data.decode("utf-8", "strict")
    source_rows.append({**row, **ident})
evidence_rows = []
for row in DESC["evidence"]:
    data = read(OUT / row["relative"])
    evidence_rows.append({**row, **identity(data)})

def loaded(rel):
    return json.loads(read(OUT / rel))

tree = loaded("raw/hepta-head-tree.json")
merge = loaded("raw/hepta-pr-merge-tree.json")
if tree["truncated"] or merge["truncated"] or len(tree["tree"]) != 2862 or tree["tree"] != merge["tree"]:
    raise ValueError("head/merge complete tree relationship")
tree_map = {row["path"]: row for row in tree["tree"]}
for row in source_rows:
    if tree_map[row["path"]]["sha"] != row["git_blob"]:
        raise ValueError("source and fixed upstream tree disagree")

TARGET_SOURCE = "42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715"
TARGET_COMPILER = "970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4"
HEAD = "25c165ba7c80e3e1124acd4efb083c637fbb275a"
MERGE = "65157863f1c193267b19cc86873f39b82dac65ee"

def log_proof(relative, payload_relative, commit, artifact_id, artifact_size, artifact_sha):
    raw = read(OUT / relative)
    text = raw.decode("utf-8", "strict")
    reports = []
    for index, line in enumerate(text.splitlines()):
        at = line.find("{")
        if at < 0:
            continue
        try:
            report = json.loads(line[at:])
        except json.JSONDecodeError:
            continue
        if (type(report) is dict and report.get("source_sha256") == TARGET_SOURCE
                and report.get("compiler_sha256") == TARGET_COMPILER):
            reports.append((index + 1, line[at:], report))
    if len(reports) != 1:
        raise ValueError("unique bootstrap report payload")
    line, report_text, report = reports[0]
    if (report["status"] != "PASS" or report["native_generations"] != 3
            or report["empty_path_rebuilds"] != 2
            or report["shape"] != {"functions": 133, "blocks": 1847, "ops": 9560}):
        raise ValueError("historical bootstrap report facts")
    if read(OUT / payload_relative) != (report_text + "\n").encode():
        raise ValueError("exact derived log JSON payload")
    if not re.search(r"^\d{4}-[^\n]+ " + re.escape(commit) + r"\r?$", text, re.M):
        raise ValueError("actual checkout commit line missing")
    if ("Artifact ID is " + str(artifact_id)) not in text:
        raise ValueError("original upload artifact identity")
    if ("Final size is " + str(artifact_size) + " bytes.") not in text:
        raise ValueError("original upload artifact size")
    if ("SHA256 digest of uploaded artifact zip is " + artifact_sha) not in text:
        raise ValueError("original upload artifact digest")
    return {"whole_log": identity(raw), "bootstrap_payload_line": line,
            "bootstrap_log_payload": identity(read(OUT / payload_relative)),
            "checkout_commit": commit, "historical_report_shape": report["shape"],
            "historical_report_status": report["status"],
            "source_sha256_reported": report["source_sha256"],
            "compiler_sha256_reported": report["compiler_sha256"],
            "upload_record": {"artifact_id": artifact_id, "bytes": artifact_size,
                              "sha256": artifact_sha},
            "artifact_zip_whole_bytes_observed": False,
            "compiler_binary_whole_bytes_observed": False,
            "generated_source_whole_bytes_observed": False}

push = loaded("raw/hepta-push-run-45540708362.json")
push_jobs = loaded("raw/hepta-push-run-45540708362-jobs.json")
pr_jobs = loaded("raw/hepta-pr-run-45540783478-jobs.json")
runs = loaded("raw/hepta-runs-head-25c165ba.json")["workflow_runs"]
pr = next(x for x in runs if x["id"] == 45540783478)
for run, jobs, rid, jid, event in [
    (push, push_jobs, 45540708362, 138958240803, "push"),
    (pr, pr_jobs, 45540783478, 138958485320, "pull_request"),
]:
    if (run["id"] != rid or run["head_sha"] != HEAD or run["run_attempt"] != 1
            or run["status"] != "completed" or run["conclusion"] != "success"
            or run["event"] != event):
        raise ValueError("original run provenance")
    if jobs["total_count"] != 1 or len(jobs["jobs"]) != 1:
        raise ValueError("original job cardinality")
    job = jobs["jobs"][0]
    if (job["id"] != jid or job["run_id"] != rid or job["run_attempt"] != 1
            or job["head_sha"] != HEAD or job["status"] != "completed"
            or job["conclusion"] != "success" or len(job["steps"]) != 13
            or any(x["status"] != "completed" or x["conclusion"] != "success" for x in job["steps"])):
        raise ValueError("original terminal job/steps")

push_proof = log_proof(
    "raw/hepta-push-job-138958240803.log",
    "derived/push-bootstrap-report-log-payload.json", HEAD,
    14989660446, 6282262,
    "dc7bc9ce93eab83195489672111a661ef272dbd31f9db87be4b901a07b61ff4b")
pr_proof = log_proof(
    "raw/hepta-pr-job-138958485320.log",
    "derived/pr-bootstrap-report-log-payload.json", MERGE,
    14989765381, 6282266,
    "c01a4c5bfce88a9b9ed8a01f23e2bb0e035c48d2eec3b022a067ad4194dac9aa")
for relative in ("raw/hepta-push-run-45540708362-artifacts.json",
                 "raw/hepta-pr-run-45540783478-artifacts.json",
                 "raw/heptakernel-run-45644780592-artifacts.json"):
    if loaded(relative) != {"total_count": 0, "artifacts": []}:
        raise ValueError("current artifact-list observation")
downloads = loaded("observations/artifact-download-observations.json")
if any(x["error_code"] != "NOT_FOUND" or x["http_status"] != "404"
       or x["artifact_bytes_received"] != 0 for x in downloads["results"]):
    raise ValueError("direct download observation")
original_claim = loaded("inputs/original-claim-report.json")
if (original_claim["compiler_sha256"] != TARGET_COMPILER
        or original_claim["compiler_source_sha256"] != TARGET_SOURCE):
    raise ValueError("claim report's historical compiler binding")

def function_text(source, name):
    marker = "\ndef " + name + "("
    # Upstream authoring bodies are string literals, not outer Python defs.
    # Extract from the literal value so closing quotes and module statements
    # never become part of a function excerpt. No expression is evaluated.
    try:
        outer = ast.parse(source)
    except SyntaxError:
        outer = None
    if outer is not None:
        literals = [n.value for n in ast.walk(outer)
                    if isinstance(n, ast.Constant) and type(n.value) is str
                    and (marker in n.value or n.value.startswith(marker[1:]))]
        if len(literals) > 1:
            raise ValueError("ambiguous source literal " + name)
        if literals:
            source = literals[0]
    begin = source.find(marker)
    if begin < 0:
        if source.startswith("def " + name + "("):
            begin = 0
        else:
            raise ValueError("function absent " + name)
    else:
        begin += 1
    end = source.find("\ndef ", begin + 1)
    # Functions selected here terminate before another source function,
    # except two top-level helpers delimited explicitly below.
    return source[begin:end if end >= 0 else len(source)].rstrip() + "\n"

select = [
    ("tools/generate_hia_selfhost.py", name) for name in
    ["parse_function", "parse_params", "edge", "instruction", "operation",
     "function_start", "copy_argument", "load_var", "store_var", "normalize",
     "cast_integer"]
] + [
    ("tools/hia_selfhost_multi_results.py", name) for name in
    ["read_result_types", "return_results", "call_results"]
] + [
    ("tools/hia_selfhost_signed.py", name) for name in
    ["integer_type", "scalar_type", "integer_width", "scalar_literal"]
] + [("tools/hia_selfhost_names.py", "read_function_name")]
selected = []
for path, name in select:
    source = snapshots[path]
    excerpt = function_text(source, name)
    selected.append({"path": path, "function": name,
                     "source_file": next(r for r in source_rows if r["path"] == path)["git_blob"],
                     "text_identity": identity(excerpt.encode()), "text": excerpt})
selected_identity = fresh("review/selected-mixed-width-source-functions.json",
                          json_bytes({"schema": "heptakernel.source-function-excerpts.v1",
                                      "scope": "text only; no imported or invoked project function",
                                      "functions": selected}))

ordinary_authoring = read(OUT / "inputs/current-ordinary/authoring-source.txt").decode()
ordinary_compile = function_text(ordinary_authoring, "compile")
compile_identity = fresh("review/current-ordinary-compile-function.txt", ordinary_compile.encode())
for old in ("put(w, 704, 128)", "put(w, 712, 1536)", "put(w, 720, 8192)", "put(w, 728, 12000)"):
    if ordinary_compile.count(old) != 1:
        raise ValueError("default capacity declaration")
for extended in ("put(w, 704, 192)", "put(w, 712, 2048)", "put(w, 720, 10000)", "put(w, 728, 16000)"):
    if ordinary_compile.count(extended) != 2:
        raise ValueError("two explicit compiler profile capacities")
if 'HEADER = b"hia-asm.v1 hepta.hia.program.v8 selfhost\\n"' not in snapshots["tools/qualify_hia_kernel_selfhost_invlpg.py"]:
    raise ValueError("fixed original source header")
for source in snapshots.values():
    ast.parse(source)  # Parse outer source syntax as data; never compile/exec/import.

inventory = {
    "schema": "heptakernel.kernel-compiler-source-custody-inputs.v1",
    "upstream_commit": HEAD, "source_files": source_rows,
    "raw_and_observation_files": evidence_rows, "current_ordinary_inputs": local_inputs,
    "current_ordinary_compiler_read_only_identity": compiler_identity,
    "candidate_source_generation_executed": False,
}
inventory_identity = fresh("input-manifest.json", json_bytes(inventory))
report = {
    "schema": "heptakernel.ready-claim-kernel-compiler-source-review.v1",
    "status": "STATIC_MIXED_WIDTH_SUPPORTED_ORIGINAL_COMPILER_CUSTODY_MISSING",
    "source_basis": {"repository": "TrillionniumFoundation/Hepta", "commit": HEAD,
                     "whole_tree_entries": 2862, "pr_merge_commit": MERGE,
                     "complete_head_and_pr_merge_trees_equal": True},
    "historical_push": push_proof, "historical_pull_request": pr_proof,
    "original_kernel_claim_binds_same_reported_source_and_compiler": True,
    "current_artifact_lists_empty": True, "direct_original_artifact_downloads": "404 NOT_FOUND",
    "deletion_or_expiration_cause_proved": False,
    "original_generated_source_bytes_recovered": False, "original_compiler_binary_recovered": False,
    "mixed_width": {
        "status": "SUPPORTED_BY_EXACT_HISTORICAL_AUTHORING_SOURCE_REVIEW",
        "u32_type_code": 3, "scalar_storage_bytes": 8, "value_slot_stride_bytes": 16,
        "block_and_edge_types": "exact declared types; u32 is admitted and copied without resource second word",
        "internal_call": "callee argument and result types checked; independent staging buffers, not SysV return-register inference",
        "u32_return": "return_results/call_results copy the normalized full scalar word with exact u32 type",
        "u32_normalization": "emit bytes 89 c0 (mov eax,eax) clears high 32 bits",
        "widening_cast": "wrap cast accepts integer type 3 to type 1; target u64 normalization preserves canonical source word",
        "f3_range_reasoning": "right-shift scan begins at 0 and increments at most 64 times; all u32 intermediates canonical",
        "kernel_extensions": "six fixed extend_source definitions add profile/opcode/terminal handling; no replacement of this scalar path",
        "new_whole_ready_claim_compilation_observed": False,
    },
    "ordinary_compiler": {
        "whole_identity": compiler_identity, "profile_source": compile_identity,
        "original_requested_header": "hia-asm.v1 hepta.hia.program.v8 selfhost\n",
        "original_reported_shape": {"functions": 133, "blocks": 1847, "instructions": 9560},
        "v8_limits": {"functions": 128, "blocks": 1536, "instructions": 8192, "relocations": 12000},
        "direct_original_v8_build": "STATICALLY_EXCEEDS_THREE_ADMISSION_LIMITS",
        "compiler_profile_limits": {"functions": 192, "blocks": 2048, "instructions": 10000, "relocations": 16000},
        "proposed_new_header": "hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n",
        "proposed_body": "exact original 42f8 body after first LF; new whole SHA must be recorded separately",
        "proposed_build_admission": "SOURCE_PLAN_ONLY; no generated input, compiler execution, output size or acceptance observed",
        "no_exports_and_no_alloc": "historical document builder declares only read/write/trap effects and no exports",
    },
    "generation_safety": {
        "old_generator_imported": False, "old_qualifier_invoked": False,
        "old_Code_instantiated": False, "old_verify_program_invoked": False,
        "old_render_assembly_invoked": False,
        "reason_for_separate_constructor": "original Code.__new__, verifier, canonical wire and renderer may select native providers",
        "planned_constructor": "separate audited data-only authoring logic with fixed inputs and exact final SHA gate",
        "original_source_sha256_required": TARGET_SOURCE,
        "full_source_hash_match_observed": False,
    },
    "new_calls_by_this_review": {"project_methods": 0, "compilers": 0, "native_subjects": 0, "guest_boots": 0},
    "input_manifest": inventory_identity, "selected_source_functions": selected_identity,
    "review_limits": [
        "Function excerpts and manual reasoning do not substitute for generated 42f8 bytes or an e84c compiler result.",
        "Historical log JSON payloads are exact payload substrings plus LF, not the absent pretty report.json files.",
        "The complete saved log contains earlier historical test reports; no test was replayed and no historical scope is promoted.",
        "The data-only constructor and compiler-profile header derivative are proposed, not executed by this packet.",
        "Previously stopped loader, owner, native and guest work remains stopped.",
    ],
}
report_identity = fresh("review/source-and-custody-review.json", json_bytes(report))
for path in OUT.rglob("*"):
    if path.is_file():
        os.chmod(path, 0o600)
# Final complete re-read of every retained source/raw input and current compiler.
for row in source_rows + evidence_rows + local_inputs:
    if identity(read(OUT / row["relative"])) != {k: row[k] for k in ("bytes", "sha256", "git_blob")}:
        raise ValueError("input postcheck")
if identity(read(OLD / "compiler-rebuilt-2")) != compiler_identity:
    raise ValueError("current compiler postcheck")
print(json.dumps({"status": report["status"], "report": report_identity,
                  "input_manifest": inventory_identity,
                  "source_files": len(source_rows), "retained_evidence_inputs": len(evidence_rows),
                  "current_ordinary_saved_inputs": len(local_inputs),
                  "project_methods": 0, "compiler_calls": 0, "native_calls": 0, "guest_boots": 0},
                 sort_keys=True))
